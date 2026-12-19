// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::fetch::{Discovery, Resource};
use crate::io::read_public_file;
use anyhow::{Context, Result, bail, ensure};
use openssl::{
    ssl::SslFiletype,
    stack::Stack,
    x509::{
        X509, X509Crl, X509Ref, X509StoreContext,
        store::{X509Lookup, X509StoreBuilder},
        verify::{X509VerifyFlags, X509VerifyParam},
    },
};
use std::{io::Write, path::PathBuf};

enum Status {
    Good,
    Revoked,
}

// The full path was verified first. Pin each check to its actual issuer.
fn issuer_store(issuer: &X509Ref, flags: X509VerifyFlags) -> Result<X509StoreBuilder> {
    let mut store = X509StoreBuilder::new()?;
    store.add_cert(issuer.to_owned())?;
    let mut params = X509VerifyParam::new()?;
    params.set_auth_level(2);
    params.set_flags(X509VerifyFlags::PARTIAL_CHAIN | flags)?;
    store.set_param(&params)?;
    Ok(store)
}

fn decode_crl(bytes: &[u8]) -> Result<X509Crl> {
    let crl = X509Crl::from_der(bytes)?;
    ensure!(crl.to_der()? == bytes, "invalid or trailing CRL data");
    Ok(crl)
}

fn check_crl(cert: &X509Ref, issuer: &X509Ref, crl: &X509Crl) -> Result<Status> {
    ensure!(crl.next_update().is_some(), "CRL has no expiry");
    // OpenSSL checks the signature, validity, key usage and distribution point.
    let mut store = issuer_store(issuer, X509VerifyFlags::CRL_CHECK)?;
    let mut file = tempfile::NamedTempFile::new()?;
    file.write_all(&crl.to_pem()?)?;
    let path = file.path().to_str().context("CRL path must be UTF-8")?;
    store
        .add_lookup(X509Lookup::file())?
        .load_crl_file(path, SslFiletype::PEM)?;
    let mut ctx = X509StoreContext::new()?;
    let untrusted = Stack::new()?;
    ctx.init(&store.build(), cert, &untrusted, |ctx| {
        if ctx.verify_cert()? {
            Ok(Ok(Status::Good))
        } else if ctx.error().as_raw() == openssl_sys::X509_V_ERR_CERT_REVOKED {
            Ok(Ok(Status::Revoked))
        } else {
            Ok(Err(anyhow::anyhow!("CRL verification: {}", ctx.error())))
        }
    })?
}

fn remote_crl(cert: &X509Ref, issuer: &X509Ref, discovery: &mut Discovery) -> Result<Status> {
    let points = cert
        .crl_distribution_points()
        .context("missing CRL distribution points")?;
    let urls = points
        .iter()
        .filter_map(|p| p.distpoint()?.fullname())
        .flat_map(|names| names.iter())
        .filter_map(|name| name.uri());
    discovery.obtain(Resource::Crl, urls, |bytes| {
        let crl = if bytes.starts_with(&[0x30]) {
            decode_crl(bytes)?
        } else {
            X509Crl::from_pem(bytes)?
        };
        check_crl(cert, issuer, &crl)
    })
}

pub(super) fn check(chain: &[X509], paths: &[PathBuf], discovery: &mut Discovery) -> Result<()> {
    let mut local = Vec::new();
    for path in paths {
        let bytes = read_public_file(path, 16 * 1024 * 1024)?;
        if bytes.starts_with(&[0x30]) {
            local.push(decode_crl(&bytes)?);
        } else {
            let blocks = pem::parse_many(&bytes)?;
            ensure!(!blocks.is_empty(), "empty CRL bundle: {}", path.display());
            for block in blocks {
                ensure!(
                    block.tag() == "X509 CRL",
                    "expected X509 CRL in {}",
                    path.display()
                );
                local.push(decode_crl(&block.into_contents())?);
            }
        }
    }
    for (depth, pair) in chain.windows(2).enumerate() {
        let (cert, issuer) = (&pair[0], &pair[1]);
        let mut good = false;
        for crl in &local {
            if crl.issuer_name().try_cmp(issuer.subject_name())?.is_eq() {
                match check_crl(cert, issuer, crl) {
                    Ok(Status::Revoked) => bail!("certificate revoked at depth {depth}"),
                    Ok(Status::Good) => good = true,
                    Err(err) => log::debug!("unusable local CRL: {err:#}"),
                }
            }
        }
        if !good {
            let status = remote_crl(cert, issuer, discovery)
                .with_context(|| format!("no current revocation evidence at depth {depth}"))?;
            ensure!(
                matches!(status, Status::Good),
                "certificate revoked at depth {depth}"
            );
        }
    }
    Ok(())
}
