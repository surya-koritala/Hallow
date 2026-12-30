// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! The leader for many machines: staged rollouts, roles, company sign-in, the
//! audit log, Git sync and leader failover. See `LICENSE` in this folder.

pub mod accounts;
pub mod alerts;
pub mod archives;
pub mod auth;
pub mod changes;
pub mod fleet;
pub mod gitops;
pub mod ha;
pub(crate) mod health;
pub mod history;
pub(crate) mod machines;
pub mod oidc;
pub mod opamp;
pub mod passkeys;
pub(crate) mod prices;
pub mod saml;
mod savings;
pub mod signin;
pub mod upgrades;

use bytes::{BufMut, Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::body::Incoming;

pub(crate) const MAX_API_BODY_BYTES: usize = 4 * 1024 * 1024;

pub(crate) async fn read_body_bounded(mut body: Incoming, max: usize) -> Result<Bytes, ()> {
    let mut buf = BytesMut::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| ())?;
        if let Some(chunk) = frame.data_ref() {
            if buf.len().saturating_add(chunk.len()) > max {
                return Err(());
            }
            buf.put_slice(chunk);
        }
    }
    Ok(buf.freeze())
}
