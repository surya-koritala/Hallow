// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! The leader for many machines: staged rollouts, roles, company sign-in, the
//! audit log, Git sync and leader failover. See `LICENSE` in this folder.

pub mod auth;
pub mod fleet;
pub mod gitops;
pub mod ha;
pub mod opamp;
pub mod saml;
