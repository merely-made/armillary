// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

use serde::{Deserialize, Serialize};

/// A custody operation, one per custody call. A call made as a named persona
/// is the operation of the call it wraps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustodyOperation {
    Payload,
    VaultCommand,
    UnlockNative,
    ChangePassphraseNative,
    LockVault,
    Status,
    Roster,
    ChooseProfile,
    CreateProfile,
    Release,
    Attest,
    Sign,
    IssueStationGrant,
    RevokeDevice,
    WatchLock,
    ReleaseEpochKeys,
    /// A device key a transport binds, made from this machine's own seed.
    DeviceCarrierKey,
    /// The public half of a device author key; the key never leaves.
    DeviceAuthorKey,
    /// A signature with a device author key, made inside custody.
    DeviceAuthorSign,
    /// A device's X25519 key-agreement secret, for the transport that
    /// agrees keys with it.
    DeviceAgreementKey,
    /// A persona's signed public documents: its own and each device's.
    Documents,
    /// Set this machine's entries in its device document, under device
    /// labels the app may use; custody derives the keys and signs.
    PublishDeviceEntries,
    /// Enrolling a second machine, one operation per step. Custody makes and
    /// reads each pairing message and holds the pairing; the app carries the
    /// bytes between machines. First machine: open a pairing for the persona
    /// in use and get its ticket.
    PairingOpen,
    /// Second machine: answer a ticket.
    PairingAnswer,
    /// First machine: take the answer; get the reveal and the code.
    PairingAccept,
    /// Second machine: take the reveal; get the code.
    PairingReveal,
    /// Either machine: say the codes were compared. Custody asks its owner.
    PairingConfirm,
    /// Second machine: install what the first issued, as a persona here.
    PairingInstall,
    /// Either machine: drop the open pairing.
    PairingCancel,
    /// Hand custody a signed persona document for a persona it already
    /// holds one for; custody verifies it and keeps the later of the two.
    TakePersonaDocument,
    /// After a rotation, on the machine that enrolled a device: custody
    /// makes that device's sealed refresh message, for the app to carry.
    MakeRefresh,
    /// On the enrolled machine: custody opens its refresh and moves epoch.
    InstallRefresh,
    /// This machine's id in the wallet's device roster; public, never mints.
    RosterDeviceId,
}

impl CustodyOperation {
    /// The operation's wire name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Payload => "payload",
            Self::VaultCommand => "vault_command",
            Self::UnlockNative => "unlock_native",
            Self::ChangePassphraseNative => "change_passphrase_native",
            Self::LockVault => "lock_vault",
            Self::Status => "status",
            Self::Roster => "roster",
            Self::ChooseProfile => "choose_profile",
            Self::CreateProfile => "create_profile",
            Self::Release => "release",
            Self::Attest => "attest",
            Self::Sign => "sign",
            Self::IssueStationGrant => "issue_station_grant",
            Self::RevokeDevice => "revoke_device",
            Self::WatchLock => "watch_lock",
            Self::ReleaseEpochKeys => "release_epoch_keys",
            Self::DeviceCarrierKey => "device_carrier_key",
            Self::DeviceAuthorKey => "device_author_key",
            Self::DeviceAuthorSign => "device_author_sign",
            Self::DeviceAgreementKey => "device_agreement_key",
            Self::Documents => "documents",
            Self::PublishDeviceEntries => "publish_device_entries",
            Self::PairingOpen => "pairing_open",
            Self::PairingAnswer => "pairing_answer",
            Self::PairingAccept => "pairing_accept",
            Self::PairingReveal => "pairing_reveal",
            Self::PairingConfirm => "pairing_confirm",
            Self::PairingInstall => "pairing_install",
            Self::PairingCancel => "pairing_cancel",
            Self::TakePersonaDocument => "take_persona_document",
            Self::MakeRefresh => "make_refresh",
            Self::InstallRefresh => "install_refresh",
            Self::RosterDeviceId => "roster_device_id",
        }
    }
}
