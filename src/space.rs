// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 assembler-0

//! Space capability rights and mapping calls (MEM-5, MEM-16).

use crate::object::Rights;

/// Every right a Space handle can carry. `ATTACH` binds execution,
/// `MANAGE` edits mappings and `QUERY` reads them.
pub const SPACE_RIGHTS: Rights = Rights::MANAGE
    .union(Rights::QUERY)
    .union(Rights::ATTACH)
    .union(Rights::DUP)
    .union(Rights::REVOKE);

/// The rights a supervisor gives a Task for its own Space: map, unmap and
/// query, without binding execution.
pub const MAPPING_RIGHTS: Rights = Rights::MANAGE.union(Rights::QUERY);

#[cfg(feature = "userspace")]
use crate::{
    object::Handle,
    status::StatusCode,
    syscall::{CAP_DUP, SPACE_MAP, call, space_map_rights},
};

/// Map `pages` consecutive base pages of `region`, all or nothing. Zero
/// pages selects the single-page form.
#[cfg(feature = "userspace")]
pub fn map(
    space: Handle,
    address: u64,
    region: Handle,
    offset: u64,
    rights: Rights,
    pages: u32,
) -> Result<(), StatusCode> {
    call(
        SPACE_MAP,
        space,
        [address, region.raw(), offset, space_map_rights(rights, pages)],
    )
    .map(|_| ())
}

/// Derive a Space handle. It shares the Space and removes no mapping when
/// it closes.
#[cfg(feature = "userspace")]
pub fn derive(space: Handle, slot: u32, rights: Rights) -> Result<Handle, StatusCode> {
    let [handle, ..] = call(
        CAP_DUP,
        space,
        [u64::from(slot), u64::from(rights.bits()), 0, 0],
    )?;
    Ok(Handle::from_raw(handle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_rights_exclude_attach() {
        assert!(!MAPPING_RIGHTS.contains(Rights::ATTACH));
        assert!(SPACE_RIGHTS.contains(MAPPING_RIGHTS | Rights::ATTACH));
        assert_eq!(SPACE_RIGHTS.bits(), 0x178);
    }
}
