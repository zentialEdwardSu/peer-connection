use crate::wfd::Fields;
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

/// Cleanup classification after checking the operation result and its WLAN evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LegacyStaOutcome {
    /// The original saved profile is active.
    Restored,
    /// An adapter that was idle before handoff is disconnected again.
    PreviouslyDisconnected,
    /// A confirmed operation found no recovery journal before establishing a handoff.
    JournalAbsent,
    /// A subsequent user or OS association took precedence over restoration.
    UserOverride,
    /// Cleanup needs further verification.
    Unconfirmed,
}

impl LegacyStaOutcome {
    /// Returns whether cleanup was confirmed without a user override.
    #[must_use]
    pub const fn is_clean(self) -> bool {
        matches!(
            self,
            Self::Restored | Self::PreviouslyDisconnected | Self::JournalAbsent
        )
    }
}

impl LegacyStaStatus {
    /// Classifies cleanup from native evidence and whether the operation completed successfully.
    ///
    /// An established handoff requires evidence that agrees with its reported uplink impact.
    /// An interrupted handoff can also leave a journal before changing the original association.
    #[must_use]
    pub fn cleanup_outcome(self, confirmed: bool, established: bool) -> LegacyStaOutcome {
        use LegacyStaRecovery::{PreviouslyDisconnected, Restored, UserOverride};

        match (self.uplink_changed, self.recovery) {
            (_, Some(UserOverride)) => LegacyStaOutcome::UserOverride,
            (Some(true), Some(Restored)) if confirmed => LegacyStaOutcome::Restored,
            (Some(false), Some(PreviouslyDisconnected)) if confirmed => {
                LegacyStaOutcome::PreviouslyDisconnected
            }
            (Some(false), Some(Restored)) if confirmed && !established => {
                LegacyStaOutcome::Restored
            }
            (None, None) if confirmed && !established => LegacyStaOutcome::JournalAbsent,
            _ => LegacyStaOutcome::Unconfirmed,
        }
    }
}

#[derive(Default)]
pub(crate) struct StaStatus(Mutex<LegacyStaStatus>);

impl StaStatus {
    pub(crate) fn get(&self) -> LegacyStaStatus {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn begin_check(&self) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = LegacyStaStatus::default();
    }

    pub(crate) fn begin_mutation(&self) {
        let mut status = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        status.uplink_changed = None;
        status.recovery = None;
    }

    pub(crate) fn observe(&self, fields: &Fields) {
        let mut status = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match fields.sta_association {
            1 => status.association = Some(LegacyStaAssociation::Idle),
            2 => status.association = Some(LegacyStaAssociation::AssociatedRecoverable),
            _ => {}
        }
        if let Some(changed) = fields.uplink_changed() {
            status.uplink_changed = Some(changed);
        }
        status.recovery = match fields.sta_recovery_outcome {
            1 => Some(LegacyStaRecovery::Restored),
            2 => Some(LegacyStaRecovery::PreviouslyDisconnected),
            3 => Some(LegacyStaRecovery::UserOverride),
            4 => Some(LegacyStaRecovery::Pending),
            5 => Some(LegacyStaRecovery::RestoreFailed),
            _ => status.recovery,
        };
    }

    pub(crate) fn uncertain(&self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .recovery
            .get_or_insert(LegacyStaRecovery::Pending);
    }
}

#[cfg(test)]
mod tests {
    use super::{LegacyStaOutcome, LegacyStaRecovery, LegacyStaStatus};

    #[test]
    fn only_confirmed_cleanup_without_user_override_is_clean() {
        use LegacyStaOutcome::*;
        assert!(Restored.is_clean());
        assert!(PreviouslyDisconnected.is_clean());
        assert!(JournalAbsent.is_clean());
        assert!(!UserOverride.is_clean());
        assert!(!Unconfirmed.is_clean());
    }

    #[test]
    fn station_cleanup_requires_consistent_evidence_and_preserves_user_override() {
        use LegacyStaRecovery::{
            Pending, PreviouslyDisconnected, RestoreFailed, Restored, UserOverride,
        };
        let evidence = |changed, recovery| LegacyStaStatus {
            uplink_changed: changed,
            recovery,
            ..LegacyStaStatus::default()
        };
        let restored = evidence(Some(true), Some(Restored));
        let disconnected = evidence(Some(false), Some(PreviouslyDisconnected));
        let untouched = evidence(Some(false), Some(Restored));
        let absent = evidence(None, None);
        let override_status = evidence(None, Some(UserOverride));
        assert_eq!(
            restored.cleanup_outcome(true, true),
            LegacyStaOutcome::Restored
        );
        assert_eq!(
            disconnected.cleanup_outcome(true, true),
            LegacyStaOutcome::PreviouslyDisconnected
        );
        assert_eq!(
            untouched.cleanup_outcome(true, false),
            LegacyStaOutcome::Restored
        );
        assert_eq!(
            absent.cleanup_outcome(true, false),
            LegacyStaOutcome::JournalAbsent
        );
        assert_eq!(
            override_status.cleanup_outcome(false, true),
            LegacyStaOutcome::UserOverride
        );
        for status in [
            untouched,
            absent,
            evidence(None, Some(Restored)),
            evidence(Some(true), Some(PreviouslyDisconnected)),
            evidence(Some(true), Some(Pending)),
            evidence(Some(true), Some(RestoreFailed)),
        ] {
            assert_eq!(
                status.cleanup_outcome(true, true),
                LegacyStaOutcome::Unconfirmed
            );
        }
        for status in [restored, disconnected, untouched, absent] {
            assert_eq!(
                status.cleanup_outcome(false, false),
                LegacyStaOutcome::Unconfirmed
            );
        }
    }
}
