// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use std::{convert::TryFrom, fmt, str::FromStr};
use tpm2_protocol::{
    basic::TpmHandle,
    data::{TpmHt, TpmRh},
};

#[derive(Debug)]
pub enum HandleError {
    /// Handle has more than one asterisk (`*`).
    HandleHasTooManyAsterisks,

    /// Handle contains a pattern (e.g., `*` or `?`).
    HandlePatternNotAllowed,

    /// Handle is less than eight characters.
    HandleTooShort,

    /// Handle is more than eight characters.
    HandleTooLong,

    /// Handle contains an invalid character.
    InvalidHandleCharacter(char),

    /// Handle type byte is not valid.
    InvalidHandleType(u8),
}

impl fmt::Display for HandleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HandleHasTooManyAsterisks => write!(f, "handle has more than one asterisk"),
            Self::HandlePatternNotAllowed => write!(f, "handle pattern is not allowed"),
            Self::HandleTooShort => write!(f, "handle is less than eight characters"),
            Self::HandleTooLong => write!(f, "handle has more than eight characters"),
            Self::InvalidHandleCharacter(c) => write!(f, "invalid handle character: {c}"),
            Self::InvalidHandleType(b) => write!(f, "invalid handle type: 0x{b:02x}"),
        }
    }
}

impl std::error::Error for HandleError {}

/// Parses a concrete handle whose type is one of `types`.
fn parse_typed(input: &str, types: &[TpmHt], expected: &str) -> anyhow::Result<TpmHandle> {
    let handle = input.parse::<Handle>()?.require_value()?;
    anyhow::ensure!(
        TpmHt::from_handle(handle).is_some_and(|ht| types.contains(&ht)),
        "expected {expected}"
    );
    Ok(handle.into())
}

macro_rules! typed_handle {
    ($(#[$meta:meta])* $name:ident, [$($ht:ident),+], $expected:literal) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) struct $name(TpmHandle);

        impl FromStr for $name {
            type Err = anyhow::Error;

            fn from_str(input: &str) -> anyhow::Result<Self> {
                parse_typed(input, &[$(TpmHt::$ht),+], $expected).map(Self)
            }
        }

        impl From<$name> for TpmHandle {
            fn from(handle: $name) -> Self {
                handle.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{:08x}", self.0.value())
            }
        }
    };
}

typed_handle!(
    /// A transient or persistent object handle.
    ObjectHandle,
    [Transient, Persistent],
    "a transient or persistent object handle"
);

typed_handle!(
    /// A transient object handle.
    TransientHandle,
    [Transient],
    "a transient handle"
);

typed_handle!(
    /// A persistent object handle.
    PersistentHandle,
    [Persistent],
    "a persistent handle"
);

/// The parent of an object stored in a `TPMKey` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Parent {
    /// The TCG H-2 storage primary of the owner, endorsement or platform
    /// hierarchy, recreated on demand.
    Hierarchy(TpmRh),
    /// A loaded transient or persistent object.
    Object(ObjectHandle),
}

impl Parent {
    /// Returns the handle recorded as the parent in a `TPMKey` file.
    #[must_use]
    pub(crate) fn handle(self) -> TpmHandle {
        match self {
            Self::Hierarchy(rh) => TpmHandle::new(rh.value()),
            Self::Object(handle) => handle.into(),
        }
    }
}

impl FromStr for Parent {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> anyhow::Result<Self> {
        if let Ok(handle) = input.parse() {
            return Ok(Self::Object(handle));
        }
        let rh = match input {
            "owner" => Some(TpmRh::Owner),
            "endorsement" => Some(TpmRh::Endorsement),
            "platform" => Some(TpmRh::Platform),
            _ => input
                .parse::<Handle>()
                .ok()
                .and_then(|handle| handle.require_value().ok())
                .and_then(|value| TpmRh::try_from(value).ok()),
        };
        match rh {
            Some(rh @ (TpmRh::Owner | TpmRh::Endorsement | TpmRh::Platform)) => {
                Ok(Self::Hierarchy(rh))
            }
            _ => anyhow::bail!(
                "expected owner, endorsement, platform, or a transient or persistent handle"
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Handle {
    mask: u32,
    value: u32,
}

impl Handle {
    /// Creates a new handle that represents a single, specific handle value.
    #[must_use]
    pub fn new(value: u32) -> Self {
        Self {
            mask: 0xFFFF_FFFF,
            value,
        }
    }

    /// Returns the value of the handle if it represents a single handle.
    #[must_use]
    pub fn value(&self) -> Option<u32> {
        if self.mask == 0xFFFF_FFFF {
            Some(self.value)
        } else {
            None
        }
    }

    /// Returns the concrete handle value, or an error if this is a pattern.
    ///
    /// # Errors
    ///
    /// Returns [`HandleError::HandlePatternNotAllowed`] when the handle
    /// represents a wildcard pattern.
    pub fn require_value(&self) -> Result<u32, HandleError> {
        self.value().ok_or(HandleError::HandlePatternNotAllowed)
    }

    /// Checks if a given handle value matches the handle's pattern.
    #[must_use]
    pub fn matches(&self, handle: u32) -> bool {
        (handle & self.mask) == self.value
    }
}

impl std::fmt::Display for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        if self.mask == 0 {
            write!(f, "*")
        } else {
            for i in (0..8).rev() {
                let shift = i * 4;
                let nibble_mask = (self.mask >> shift) & 0xF;
                if nibble_mask == 0xF {
                    let val = (self.value >> shift) & 0xF;
                    write!(f, "{val:x}")?;
                } else {
                    write!(f, "?")?;
                }
            }
            Ok(())
        }
    }
}

impl FromStr for Handle {
    type Err = HandleError;

    fn from_str(value_str: &str) -> Result<Self, Self::Err> {
        if value_str == "*" {
            return Ok(Self { mask: 0, value: 0 });
        }

        let asterisk_count = value_str.chars().filter(|&c| c == '*').count();
        if asterisk_count > 1 {
            return Err(HandleError::HandleHasTooManyAsterisks);
        }

        let explicit_len = value_str.len() - asterisk_count;

        if asterisk_count == 0 && explicit_len < 8 {
            return Err(HandleError::HandleTooShort);
        }
        if explicit_len > 8 {
            return Err(HandleError::HandleTooLong);
        }

        let padding = 8 - explicit_len;
        let mut mask: u32 = 0;
        let mut value: u32 = 0;
        let mut remaining = 8;

        for c in value_str.chars() {
            if c == '*' {
                remaining -= padding;
                continue;
            }

            remaining -= 1;
            let shift = remaining * 4;

            match c.to_digit(16) {
                Some(v) => {
                    mask |= 0xF << shift;
                    value |= v << shift;
                }
                None if c == '?' => {}
                None => {
                    return Err(HandleError::InvalidHandleCharacter(c));
                }
            }
        }

        Ok(Self { mask, value })
    }
}

impl TryFrom<Handle> for TpmHt {
    type Error = HandleError;

    fn try_from(handle: Handle) -> Result<Self, Self::Error> {
        let raw_handle = handle.value().ok_or(HandleError::HandlePatternNotAllowed)?;
        let ht_byte = (raw_handle >> 24) as u8;
        TpmHt::from_handle(raw_handle).ok_or(HandleError::InvalidHandleType(ht_byte))
    }
}
