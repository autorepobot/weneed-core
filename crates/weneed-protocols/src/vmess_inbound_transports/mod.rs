// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! `VMess` application handoff for stream-oriented TCP carriers.

mod dispatch;

pub use dispatch::{VmessCarrierContext, dispatch_transport_carrier};
