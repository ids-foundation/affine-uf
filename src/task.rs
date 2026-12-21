// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 assembler-0

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum TaskState {
    Open = 0,
    Closing = 1,
    Closed = 2,
}

impl TaskState {
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Open),
            1 => Some(Self::Closing),
            2 => Some(Self::Closed),
            _ => None,
        }
    }
}

use crate::{object::Rights, syscall::TASK_KEEP_CSPACE};

/// What `task_create` does with the CSpace handle (TASK-4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CSpaceUse {
    /// The Task owns the CSpace and retires it when it closes.
    Consume,
    /// The caller keeps the CSpace handle. The CSpace is bound to the Task
    /// and survives its close.
    Keep,
}

/// Every right a Task handle can carry (TASK-1).
pub const TASK_RIGHTS: Rights = Rights::MANAGE
    .union(Rights::QUERY)
    .union(Rights::ADMIT)
    .union(Rights::DUP)
    .union(Rights::REVOKE);

/// R6 of TASK_CREATE.
pub const fn create_word(rights: Rights, cspace: CSpaceUse) -> u64 {
    let keep = match cspace {
        CSpaceUse::Consume => 0,
        CSpaceUse::Keep => TASK_KEEP_CSPACE,
    };
    keep | rights.bits() as u64
}

#[cfg(feature = "userspace")]
use crate::syscall::call;
#[cfg(feature = "userspace")]
use crate::{
    object::Handle,
    status::StatusCode,
    syscall::{CAP_DUP, TASK_CLOSE, TASK_CREATE, TASK_INFO, THREAD_CONFIG_TASK},
    thread::InitialRegisters,
};

/// Create a Task that consumes `cspace`.
#[cfg(feature = "userspace")]
pub fn create(
    funding: Handle,
    space: Handle,
    cspace: Handle,
    slot: u32,
    rights: Rights,
) -> Result<Handle, StatusCode> {
    create_with(funding, space, cspace, slot, rights, CSpaceUse::Consume)
}

#[cfg(feature = "userspace")]
pub fn create_with(
    funding: Handle,
    space: Handle,
    cspace: Handle,
    slot: u32,
    rights: Rights,
    use_cspace: CSpaceUse,
) -> Result<Handle, StatusCode> {
    let [handle, ..] = call(
        TASK_CREATE,
        funding,
        [
            space.raw(),
            cspace.raw(),
            u64::from(slot),
            create_word(rights, use_cspace),
        ],
    )?;
    Ok(Handle::from_raw(handle))
}

/// Derive a Task handle that never closes the Task when dropped (TASK-2).
#[cfg(feature = "userspace")]
pub fn derive(task: Handle, slot: u32, rights: Rights) -> Result<Handle, StatusCode> {
    let [handle, ..] = call(
        CAP_DUP,
        task,
        [u64::from(slot), u64::from(rights.bits()), 0, 0],
    )?;
    Ok(Handle::from_raw(handle))
}

#[cfg(feature = "userspace")]
pub fn configure(
    thread: Handle,
    task: Handle,
    budget: Handle,
    registers: InitialRegisters,
    lend_slots: u8,
) -> Result<(), StatusCode> {
    let frame = if lend_slots == 0 {
        registers.encode()
    } else {
        registers.encode_with_lend_slots(lend_slots)
    };
    call(
        THREAD_CONFIG_TASK,
        thread,
        [task.raw(), budget.raw(), frame.as_ptr().addr() as u64, 0],
    )?;
    Ok(())
}

#[cfg(feature = "userspace")]
pub fn close(task: Handle) -> Result<(), StatusCode> {
    call(TASK_CLOSE, task, [0; 4]).map(|_| ())
}

#[cfg(feature = "userspace")]
pub fn info(task: Handle) -> Result<(TaskState, u64), StatusCode> {
    let [state, members, reserved] = call(TASK_INFO, task, [0; 4])?;
    let state = u8::try_from(state).ok().and_then(TaskState::from_raw);
    match (state, reserved) {
        (Some(state), 0) => Ok((state, members)),
        _ => Err(StatusCode::INTERNAL_FAILURE),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_word_places_the_keep_flag_above_the_rights() {
        let rights = Rights::ADMIT | Rights::QUERY;
        assert_eq!(create_word(rights, CSpaceUse::Consume), 0x140);
        assert_eq!(create_word(rights, CSpaceUse::Keep), (1 << 32) | 0x140);
        assert_eq!(create_word(TASK_RIGHTS, CSpaceUse::Consume), 0x178);
    }

    #[test]
    fn admission_is_not_a_reading_of_manage() {
        assert!(!Rights::MANAGE.contains(Rights::ADMIT));
        assert!(TASK_RIGHTS.contains(Rights::ADMIT | Rights::MANAGE));
    }
}
