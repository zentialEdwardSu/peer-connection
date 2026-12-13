use crate::wire::{Frame, Tag};
use std::sync::Mutex;

/// Selected WLAN adapter state measured immediately before a legacy station handoff.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LegacyStaAssociation {
    /// The selected adapter had no active WLAN association.
    Idle,
    /// The adapter had an active WLAN association with a restorable saved profile.
    AssociatedRecoverable,
}

/// Outcome of releasing a legacy station lease or recovering a previous process's lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LegacyStaRecovery {
    /// Windows confirmed restoration of the original profile.
    Restored,
    /// Windows returned the previously idle adapter to its disconnected state.
    PreviouslyDisconnected,
    /// A subsequent user or OS association took precedence over restoration.
    UserOverride,
    /// A journal remains or cleanup could not be confirmed.
    Pending,
    /// Windows reported that restoring the original profile failed.
    RestoreFailed,
}

/// Non-secret status reported for the explicitly selected Windows handoff adapter.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LegacyStaStatus {
    /// Most recent successful preflight measurement. Native admission rechecks before joining.
    pub association: Option<LegacyStaAssociation>,
    /// Whether the operation actually displaced an existing WLAN association.
    pub uplink_changed: Option<bool>,
    /// Confirmed cleanup outcome or an indication that recovery still needs verification.
    pub recovery: Option<LegacyStaRecovery>,
}

#[derive(Default)]
pub(crate) struct StaStatus(Mutex<LegacyStaStatus>);

impl StaStatus {
    pub(crate) fn get(&self) -> LegacyStaStatus {
        *self.0.lock().unwrap()
    }

    pub(crate) fn begin_check(&self) {
        *self.0.lock().unwrap() = LegacyStaStatus::default();
    }

    pub(crate) fn begin_mutation(&self) {
        let mut status = self.0.lock().unwrap();
        status.uplink_changed = None;
        status.recovery = None;
    }

    pub(crate) fn observe(&self, event: &Frame) {
        let mut status = self.0.lock().unwrap();
        match event.number(Tag::StaAssociation) {
            Ok(1) => status.association = Some(LegacyStaAssociation::Idle),
            Ok(2) => status.association = Some(LegacyStaAssociation::AssociatedRecoverable),
            _ => {}
        }
        if let Ok(changed) = event.number(Tag::StaUplinkChanged) {
            status.uplink_changed = Some(changed == 1);
        }
        status.recovery = match event.number(Tag::StaRecoveryOutcome) {
            Ok(1) => Some(LegacyStaRecovery::Restored),
            Ok(2) => Some(LegacyStaRecovery::PreviouslyDisconnected),
            Ok(3) => Some(LegacyStaRecovery::UserOverride),
            Ok(4) => Some(LegacyStaRecovery::Pending),
            Ok(5) => Some(LegacyStaRecovery::RestoreFailed),
            _ => status.recovery,
        };
    }

    pub(crate) fn uncertain(&self) {
        self.0
            .lock()
            .unwrap()
            .recovery
            .get_or_insert(LegacyStaRecovery::Pending);
    }
}
