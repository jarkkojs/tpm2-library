// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{EndorsementKey, status};
use anyhow::{Context, Result, ensure};
use openssl::{
    stack::Stack,
    x509::{
        X509, X509Ref, X509StoreContext,
        store::{X509Store, X509StoreBuilder},
        verify::{X509VerifyFlags, X509VerifyParam},
    },
};
use std::{
    fs,
    path::{Path, PathBuf},
};

const MAX_ISSUERS: i32 = 8;

pub(super) struct Trust {
    roots: X509Store,
    issuers: Stack<X509>,
    crls: Vec<PathBuf>,
}

impl Trust {
    pub fn load(directory: &Path) -> Result<Self> {
        let mut roots = X509StoreBuilder::new()?;
        let mut params = X509VerifyParam::new()?;
        params.set_auth_level(2);
        params.set_depth(MAX_ISSUERS);
        params.set_flags(X509VerifyFlags::X509_STRICT | X509VerifyFlags::CHECK_SS_SIGNATURE)?;
        roots.set_param(&params)?;
        let files = |name: &str| -> Result<Vec<PathBuf>> {
            let path = directory.join(name);
            let mut files = Vec::new();
            if path.try_exists()? {
                for entry in
                    fs::read_dir(&path).with_context(|| format!("reading {}", path.display()))?
                {
                    let entry = entry?;
                    if entry.file_type()?.is_file() {
                        files.push(entry.path());
                    }
                }
            }
            Ok(files)
        };
        let anchors = files("roots")?;
        ensure!(
            !anchors.is_empty(),
            "no manufacturer roots in {}",
            directory.join("roots").display()
        );
        for path in anchors {
            for root in EndorsementKey::authorities(&path)
                .with_context(|| format!("invalid root file {}", path.display()))?
            {
                roots.add_cert(root)?;
            }
        }
        let mut issuers = Stack::new()?;
        for path in files("issuers")? {
            for cert in EndorsementKey::authorities(&path)
                .with_context(|| format!("invalid issuer file {}", path.display()))?
            {
                issuers.push(cert)?;
            }
        }
        Ok(Self {
            roots: roots.build(),
            issuers,
            crls: files("crls")?,
        })
    }

    pub fn verify(&self, cert: &X509Ref) -> Result<()> {
        let mut ctx = X509StoreContext::new()?;
        let chain = ctx.init(&self.roots, cert, &self.issuers, |ctx| {
            if !ctx.verify_cert()? {
                return Ok(Err(anyhow::anyhow!(
                    "EK certificate chain at depth {}: {}",
                    ctx.error_depth(),
                    ctx.error()
                )));
            }
            Ok(EndorsementKey::verify_issuers(ctx.chain()))
        })??;
        status::check(&chain, &self.crls)
    }
}
