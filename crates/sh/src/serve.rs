// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::{
    TEARDOWN,
    emulator::{Emulator, PersistentEmulator},
};
use anyhow::{Context, Result, bail, ensure};
use argh::FromArgs;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{Mode, fchmod},
    net::{
        AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SocketAddrUnix, SocketFlags, SocketType, bind, listen, recvmsg, socket_with,
        sockopt::socket_type,
    },
};
use std::{
    fs,
    io::{IoSliceMut, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::OwnedFd,
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::atomic::Ordering,
    time::Duration,
};
use tpm2_device::{TpmDeviceError, read_frame, write_frame};
use tpm2_protocol::{
    constant::TPM_MAX_COMMAND_SIZE,
    data::{TpmRc, TpmRcBase},
};
use zeroize::{Zeroize, Zeroizing};

#[derive(FromArgs, Debug)]
#[argh(
    subcommand,
    name = "serve",
    description = "Serve a TPM 2.0 emulator for one QEMU guest (requires --vtpm).",
    help_triggers("-h", "--help", "help")
)]
pub struct Serve {
    #[argh(option, short = 's', description = "path for the QEMU control socket")]
    socket: PathBuf,
}

impl Serve {
    pub(crate) fn run(&self, directory: &Path) -> Result<()> {
        let emulator = PersistentEmulator::open(directory)
            .with_context(|| format!("cannot open emulator state in {}", directory.display()))?;
        let listener = socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )?;
        fchmod(&listener, Mode::RUSR | Mode::WUSR)?;
        bind(&listener, &SocketAddrUnix::new(&self.socket)?)
            .with_context(|| format!("cannot bind {}", self.socket.display()))?;
        let listener = UnixListener::from(listener);
        let socket = fs::symlink_metadata(&self.socket)?;
        let connection = self.accept(&listener);
        let current = fs::symlink_metadata(&self.socket)?;
        ensure!(
            current.file_type().is_socket()
                && (socket.dev(), socket.ino()) == (current.dev(), current.ino()),
            "control socket was replaced"
        );
        fs::remove_file(&self.socket)?;
        drop(listener);
        if let Some(control) = connection? {
            Qemu::new(control, emulator)?.run()?;
        }
        Ok(())
    }

    fn accept(&self, listener: &UnixListener) -> Result<Option<UnixStream>> {
        listen(listener, 1)?;
        log::info!("listening on {}", self.socket.display());
        let mut fds = [PollFd::new(listener, PollFlags::IN)];
        if Self::wait(&mut fds)? {
            return Ok(Some(listener.accept()?.0));
        }
        Ok(None)
    }

    fn wait(fds: &mut [PollFd<'_>]) -> Result<bool> {
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: 250_000_000,
        };
        while !TEARDOWN.load(Ordering::Relaxed) {
            match poll(fds, Some(&timeout)) {
                Ok(0) | Err(rustix::io::Errno::INTR) => (),
                Ok(_) => return Ok(true),
                Err(err) => return Err(err.into()),
            }
        }
        Ok(false)
    }
}

#[derive(Debug)]
enum Control {
    GetCapability,
    Init(u32),
    Shutdown,
    GetEstablished,
    SetLocality(u8),
    ResetEstablished(u8),
    Stop,
    SetDataFd(OwnedFd),
    SetBufferSize,
}

impl Control {
    const SET_DATA_FD: u32 = 16;
    fn receive(stream: &mut UnixStream) -> Result<Option<Self>> {
        let mut bytes = [0; 4];
        let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = RecvAncillaryBuffer::new(&mut storage);
        let msg = recvmsg(
            &*stream,
            &mut [IoSliceMut::new(&mut bytes)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        )?;
        if msg.bytes == 0 {
            return Ok(None);
        }
        ensure!(
            !msg.flags.contains(ReturnFlags::CTRUNC),
            "truncated control message"
        );
        stream.read_exact(&mut bytes[msg.bytes..])?;
        let code = u32::from_be_bytes(bytes);
        let mut fd = None;
        for message in control.drain() {
            let RecvAncillaryMessage::ScmRights(rights) = message else {
                bail!("unexpected ancillary message");
            };
            for received in rights {
                ensure!(
                    code == Self::SET_DATA_FD && fd.is_none(),
                    "unexpected data descriptor"
                );
                fd = Some(received);
            }
        }
        let mut argument = || -> std::io::Result<[u8; 4]> {
            let mut word = [0; 4];
            stream.read_exact(&mut word)?;
            Ok(word)
        };
        let command = match code {
            1 => Self::GetCapability,
            2 => Self::Init(u32::from_be_bytes(argument()?)),
            3 => Self::Shutdown,
            4 => Self::GetEstablished,
            5 => Self::SetLocality(argument()?[0]),
            11 => Self::ResetEstablished(argument()?[0]),
            14 => Self::Stop,
            Self::SET_DATA_FD => Self::SetDataFd(fd.context("missing QEMU data descriptor")?),
            17 => {
                argument()?;
                Self::SetBufferSize
            }
            _ => bail!("unknown control command {code}"),
        };
        Ok(Some(command))
    }
}

struct Qemu {
    control: UnixStream,
    data: Option<UnixStream>,
    emulator: PersistentEmulator,
    locality: u8,
    stopped: bool,
}

impl Qemu {
    const CAPABILITIES: u32 = 0x348f;

    fn new(control: UnixStream, emulator: PersistentEmulator) -> Result<Self> {
        Self::configure(&control)?;
        Ok(Self {
            control,
            data: None,
            emulator,
            locality: 0,
            stopped: true,
        })
    }

    fn configure(stream: &UnixStream) -> Result<()> {
        let timeout = Some(Duration::from_secs(2));
        stream.set_read_timeout(timeout)?;
        stream.set_write_timeout(timeout)?;
        Ok(())
    }

    fn run(&mut self) -> Result<()> {
        let mut frame = Zeroizing::new(Vec::with_capacity(TPM_MAX_COMMAND_SIZE));
        let mut response = Zeroizing::new(Vec::with_capacity(TPM_MAX_COMMAND_SIZE));
        loop {
            let control = PollFd::new(&self.control, PollFlags::IN);
            let fds: &mut [_] = match &self.data {
                Some(data) => &mut [control, PollFd::new(data, PollFlags::IN)],
                None => &mut [control],
            };
            if !Serve::wait(fds)? {
                return Ok(());
            }
            if !fds[0].revents().is_empty() {
                let Some(command) = Control::receive(&mut self.control)? else {
                    return Ok(());
                };
                log::debug!("control: {command:?}");
                let done = matches!(command, Control::Shutdown);
                self.handle(command)?;
                if done {
                    return Ok(());
                }
            } else if let Some(data) = &mut self.data {
                match read_frame(data, &mut frame) {
                    Ok(()) => (),
                    Err(TpmDeviceError::InvalidFrameSize(_)) => {
                        Emulator::error(TpmRc::Fmt0(TpmRcBase::CommandSize), &mut response);
                        write_frame(data, &response)?;
                        response.zeroize();
                        self.data = None;
                        continue;
                    }
                    Err(TpmDeviceError::Io(err))
                        if err.kind() == std::io::ErrorKind::UnexpectedEof =>
                    {
                        self.data = None;
                        continue;
                    }
                    Err(err) => return Err(err.into()),
                }
                if self.stopped {
                    Emulator::error(TpmRc::Fmt0(TpmRcBase::Initialize), &mut response);
                } else {
                    self.emulator
                        .execute(self.locality, &frame, &mut response)?;
                }
                frame.zeroize();
                write_frame(data, &response)?;
                response.zeroize();
            }
        }
    }

    fn handle(&mut self, command: Control) -> Result<()> {
        let mut reply = [0; 16];
        let mut size = 4;
        let mut rc = TpmRcBase::Success;
        match command {
            Control::GetCapability => {
                reply[4..8].copy_from_slice(&Self::CAPABILITIES.to_be_bytes());
                size = 8;
            }
            Control::SetDataFd(fd) => {
                ensure!(self.data.is_none(), "data channel already connected");
                ensure!(
                    socket_type(&fd)? == SocketType::STREAM,
                    "expected a stream socket"
                );
                let data = UnixStream::from(fd);
                data.peer_addr()
                    .context("expected a connected Unix socket")?;
                Self::configure(&data)?;
                self.data = Some(data);
            }
            Control::SetBufferSize => {
                let limit = u32::try_from(TPM_MAX_COMMAND_SIZE)?.to_be_bytes();
                reply[4..].as_chunks_mut::<4>().0.fill(limit);
                size = 16;
            }
            Control::Init(flags) => {
                if flags & !1 != 0 {
                    rc = TpmRcBase::Value;
                } else {
                    self.emulator.reset();
                    self.locality = 0;
                    self.stopped = false;
                }
            }
            Control::GetEstablished => size = 8,
            Control::ResetEstablished(locality) => {
                if !matches!(locality, 3 | 4) {
                    rc = TpmRcBase::Locality;
                }
            }
            Control::SetLocality(locality) => {
                if locality <= 4 {
                    self.locality = locality;
                } else {
                    rc = TpmRcBase::Locality;
                }
            }
            Control::Stop | Control::Shutdown => self.stopped = true,
        }
        reply[..4].copy_from_slice(&rc.value().to_be_bytes());
        self.control.write_all(&reply[..size])?;
        Ok(())
    }
}
