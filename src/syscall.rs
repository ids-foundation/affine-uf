// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 assembler-0

//! Register-level syscall selectors.

/// R2 names the funding Pool, R3 the object type, R4 the destination slot
/// and R5 the requested rights. R6 is zero for Space. For CSpace, its low
/// word is the initial slot count and its high word the maximum slot count.
/// For Region, R6 is the byte length taken from the Pool's returned frames.
/// Return the installed handle in R3.
pub const OBJ_CREATE: u64 = 0x00;
/// R2 names an object. Return its type, rights and incarnation in R3–R5.
pub const OBJ_INFO: u64 = 0x01;
/// Close the handle in R2.
pub const OBJ_CLOSE: u64 = 0x02;
/// Derive a Pool, Port, Signal or Region handle into slot R3. R4 contains the requested rights.
/// R5 and R6 are zero. Return the new handle in R3.
pub const CAP_DUP: u64 = 0x03;
/// Derive a Port capability from the handle in R2, which requires DUP and
/// SET_BADGE. R3 is the destination slot, R4 the narrowed rights and
/// R5 the new badge. R6 is zero. Return the handle in R3.
pub const CAP_MINT: u64 = 0x04;

/// R2 names the source capability. R3 and R4 name the source and destination
/// CSpaces in the active CSpace (zero means the active CSpace). R5 is the
/// destination slot. Return the new handle in R3.
pub const CAP_MOVE: u64 = 0x05;
/// Drop the handle in R2.
pub const CAP_DROP: u64 = 0x06;
/// R2 names a capability with REVOKE. R3 through R6 are zero. Retire the
/// descendants and drain their live uses before returning.
pub const CAP_REVOKE: u64 = 0x07;
/// R2 names the CSpace with MANAGE, or is `ACTIVE_CSPACE` for the caller's
/// own CSpace, which needs no capability but requires that the CSpace was
/// created with `CSPACE_OCCUPANT_GROWTH` (OBJ-5a). R3 is the new slot count.
pub const CSPACE_GROW: u64 = 0x08;
/// Handle zero is never live. Where a call takes it, operand zero names the
/// caller's own object of the type the call works on, without a capability:
/// `ACTIVE_CSPACE` for `CSPACE_GROW` and the CSpace operands of `CAP_MOVE`,
/// and `ACTIVE_BUDGET` for `BUDGET_INFO`. The two names are the same value.
pub const ACTIVE_CSPACE: Handle = Handle::from_raw(0);
/// A flag in R3 of `OBJ_CREATE` with the CSpace type, beside the object type
/// in the low 32 bits: Threads that run in the new CSpace may grow it up to
/// its maximum with `CSPACE_GROW` on `ACTIVE_CSPACE` (OBJ-5a). It is zero
/// for every other type.
pub const CSPACE_OCCUPANT_GROWTH: u64 = 1 << 32;

/// Grow the caller's active CSpace to `count` slots (OBJ-5a).
#[cfg(feature = "userspace")]
pub fn cspace_grow_active(count: u32) -> Result<(), StatusCode> {
    call(CSPACE_GROW, ACTIVE_CSPACE, [u64::from(count), 0, 0, 0]).map(|_| ())
}

/// R2 names the parent Pool. R3 is the quota in bytes, R4 the destination
/// slot, and R5 the child Pool rights. Return the installed handle in R3.
pub const POOL_SPLIT: u64 = 0x40;
/// R2 and R3 name the parent and child Pools, respectively.
pub const POOL_MERGE: u64 = 0x41;
/// R2 is the Region, R3 the split offset, R4 the destination slot for the
/// upper Region, and R5 the Pool funding its descriptor. Return its handle
/// in R3. The original handle retains the lower range.
pub const REGION_SPLIT: u64 = 0x42;
/// R2 names an exclusively held base-page Region to initialize to zero.
pub const REGION_ZERO: u64 = 0x43;
/// R2 names the Pool. Return total, charged and delegated bytes in R3–R5.
pub const POOL_USAGE: u64 = 0x45;
/// R2 names a Region with QUERY. Return its byte length and mapping granule
/// in R3 and R4. R5 is reserved and returns zero.
pub const REGION_INFO: u64 = 0x46;
/// R2 names an exclusive base-page Region with WRITE. Copy R4 bytes from
/// the calling Space at R3 and zero the remainder. R5 and R6 are zero.
/// An inaccessible input leaves the destination unchanged.
pub const REGION_LOAD: u64 = 0x47;
/// R2 names the lower Region and R3 the adjacent upper Region. Both must
/// have MANAGE and identical rights. Merge into the lower handle and
/// consume the upper handle. R4 through R6 are zero.
pub const REGION_MERGE: u64 = 0x48;

/// Map Region pages. R2 is the Space with MANAGE, R3 the virtual address,
/// R4 the Region, R5 the byte offset in the Region. R6 bits 0–31 are the
/// mapping rights and bits 32–63 the page count ([`space_map_rights`]).
/// A zero count maps one base page. A nonzero count maps that many
/// consecutive pages all or nothing: a failure removes every mapping the
/// call made before it returns the failing page's status (MEM-5).
pub const SPACE_MAP: u64 = 0x80;
/// Bit position of the page count in R6 of SPACE_MAP.
pub const SPACE_MAP_PAGES_SHIFT: u32 = 32;

/// R6 of SPACE_MAP: mapping rights and page count (zero for one page).
pub const fn space_map_rights(rights: crate::object::Rights, pages: u32) -> u64 {
    ((pages as u64) << SPACE_MAP_PAGES_SHIFT) | rights.bits() as u64
}
/// R2 names a Space with MANAGE. R3 is the base address, and R5–R6 are zero.
/// With R4 zero, remove a single Region mapping at R3. With R4 nonzero,
/// remove Region mappings in the R4-byte range and return their count in R3.
/// Range arguments are base-page aligned. Holes and nucleus mappings are skipped.
pub const SPACE_UNMAP: u64 = 0x81;
/// R2 is the Space, R3 the mapping base, R4 a Region handle authorizing
/// the new protection, and R5 the new rights.
pub const SPACE_PROTECT: u64 = 0x82;
/// R2 names the Space and R3 is an address in the mapping. Return the
/// mapping's virtual base, length and rights in R3–R5.
pub const SPACE_QUERY: u64 = 0x83;

/// Atomically replace one mapped base page. R2 names the Space with MANAGE,
/// R3 is the virtual base, R4 names the new Region, R5 is the expected old
/// Region incarnation from OBJ_INFO, and R6 sets the new mapping rights.
/// Returns VALUE_CHANGED if the base maps a different Region.
pub const SPACE_REPLACE: u64 = 0x84;

/// R2 names the Region. R3 is the per-thread slot, R4 is the byte offset,
/// R5 is the byte length, and R6 contains the requested Region rights. The
/// caller must hold WINDOW and the requested READ/WRITE rights.
pub const WINDOW_BIND: u64 = 0x85;
/// R2 is the per-thread slot. R3 through R6 are zero. Unbinding is idempotent.
pub const WINDOW_UNBIND: u64 = 0x86;
/// R2 is the per-thread slot. R3 through R6 are zero. Returns the Region
/// incarnation, byte offset and byte length in R3 through R5.
pub const WINDOW_INFO: u64 = 0x87;
/// WINDOW_INFO query in R3. Return the ALET, byte length and access rights
/// in R3 through R5. R4 through R6 are zero on entry.
pub const WINDOW_INFO_ACCESS: u64 = 1;

/// R2 and R4–R6 are zero. With R3 zero, return the version, execution flags
/// and base-page size using the order defined by `machine::MachineInfo`.
pub const MACHINE_INFO: u64 = 0x1c0;

/// MACHINE_INFO query in R3. Return the maximum range-unmap steps per
/// scheduler dispatch in R3 and maximum capability sweep steps in R4.
/// R5 returns zero.
pub const MACHINE_INFO_RESTART_LIMITS: u64 = 1;
/// MACHINE_INFO query in R3. Return the number of per-thread ART window
/// slots in R3. R4 and R5 return zero.
pub const MACHINE_INFO_WINDOW_LIMITS: u64 = 2;
/// MACHINE_INFO query in R3. Return the maximum object retirement steps
/// per batch in R3. R4 and R5 return zero.
pub const MACHINE_INFO_RETIREMENT_LIMITS: u64 = 3;
/// MACHINE_INFO query in R3. Return the limit on incomplete DAT purge
/// polls in a single uninterrupted Space edit attempt in R3.
pub const MACHINE_INFO_DAT_LIMITS: u64 = 4;

/// Return monotonic nanoseconds since IPL in R3.
pub const TIME_NOW: u64 = 0x1c2;

/// R2 names the new Thread, R3 its executable Space, R4 the private CSpace
/// to transfer to it, R5 its Budget, and R6 an InitialRegisters pointer.
/// Version 2 adds a lend-slot bitmap in bits 8–15 of the priority word.
/// The Space requires ATTACH and the Thread, CSpace and Budget require
/// MANAGE. A CSpace bound to a Task returns busy. Once started, the
/// Thread is owned by its capability: closing it kills the Thread (THR-5).
pub const THREAD_CONFIG: u64 = 0xc0;
/// Queue the configured Thread named in R2. R3 through R6 are zero.
pub const THREAD_START: u64 = 0xc1;
/// Suspend a started Thread named in R2. R3 through R6 are zero.
pub const THREAD_STOP: u64 = 0xc2;
/// Return a stopped Thread named in R2 to scheduling. R3 through R6 are zero.
pub const THREAD_RESUME: u64 = 0xc3;
/// Terminate the Thread named in R2 and release its execution resources.
/// R3 through R6 are zero.
pub const THREAD_KILL: u64 = 0xc4;
/// Return the Thread's state, saved instruction address and stack pointer.
pub const THREAD_REGS: u64 = 0xc5;
/// Set the Thread's priority to the value in R3, within its Budget ceiling.
pub const THREAD_SET_PRIORITY: u64 = 0xc8;
/// Cancel the wait generation in R3: a Port operation, SIGNAL_WAIT or
/// FUTEX_WAIT, which returns CANCELLED. R2 requires MANAGE. R4–R6 are zero.
/// A stale generation or a Thread with no wait returns NOT_QUIESCENT.
pub const THREAD_CANCEL_WAIT: u64 = 0xc9;

/// End the current turn and requeue the calling Thread at its priority.
pub const THREAD_YIELD: u64 = 0xca;
/// Close the calling Thread. R3 is the exit value and R2 is zero.
pub const THREAD_EXIT: u64 = 0xcb;

/// R2 names an unconfigured Budget with MANAGE. R3 names the parent Budget
/// with MANAGE, R4 is the quota in nanoseconds, R5 the period and R6 the
/// priority ceiling. The Budget takes the parent's CPU. Its ceiling, quota
/// and share of the CPU are bounded by what the parent has left (BUD-1).
pub const BUDGET_CONFIG: u64 = 0xcc;
/// Set in the ceiling operand of `budget_config`: the Budget's Thread may
/// run on while its CPU has nothing with quota to run (BUD-12).
pub const BUDGET_EXTRA_TIME: u64 = 1 << 8;
/// R2 names a Thread with QUERY. Return the generation of its active Port,
/// Signal or futex wait in R3, or zero when there is no published wait.
/// R3–R6 are zero on entry.
pub const THREAD_WAIT_INFO: u64 = 0xcd;

/// The deadline value that never expires (TIME-1). Every other deadline is
/// absolute monotonic nanoseconds. A deadline at or before the current time,
/// zero included, means do not wait: work that needs no wait completes, and
/// work that would wait returns TIMED_OUT without sending, queueing or
/// receiving anything. A call always waits for its reply, so an expired
/// call returns TIMED_OUT before delivery.
pub const NO_DEADLINE: u64 = u64::MAX;

/// R2 names a Port with WRITE. R3–R4 are message words, R5 is zero,
/// and R6 is the deadline (NO_DEADLINE for none). Buffered sends return on
/// admission and return QUEUE_FULL when the buffer has reached its capacity.
pub const PORT_SEND: u64 = 0x100;
/// PORT_RECV reports this marker in R6 for a one-way message. It carries
/// no reply authority. R3–R4 hold the message words and R5 holds the badge.
pub const PORT_MESSAGE: u64 = crate::fault::REPLY_TOKEN_BIT;
/// Maximum capacity supplied in R6 when creating a Port with OBJ_CREATE.
pub const PORT_CAPACITY_MAX: usize = 64;

/// R2 names a Port with READ. R3 through R5 must be zero. R6 is the deadline
/// (NO_DEADLINE for none). Return three
/// request words in R3 through R5 and a nonzero reply token in R6.
/// A Signal returns SIGNAL_LABEL, badge, bits and zero in R3 through R6.
/// A one-way send returns PORT_MESSAGE. A fault returns a different token
/// with REPLY_TOKEN_BIT set. For a fault, R3 contains
/// class (bits 0–7), flags (8–15) and the action ceiling (16–23), counted
/// from the least significant bit. R4–R5 contain incarnation and generation.
pub const PORT_RECV: u64 = 0x101;
/// R2 names a Port with WRITE. R3 through R5 contain the request words.
/// R6 is the deadline for delivery and reply: absolute monotonic nanoseconds,
/// or NO_DEADLINE for none. Return the reply in R3–R5.
pub const PORT_CALL: u64 = 0x102;
/// R2 is the reply token. R3 through R5 contain the reply words.
/// R6 must be zero.
pub const PORT_REPLY: u64 = 0x103;
/// R2 is a regular Port reply token. R3–R6 are zero on entry. Return the
/// invoked capability's badge in R3 while the call remains live.
pub const PORT_CALL_INFO: u64 = 0x106;

/// R2 is a live regular reply token and R3 is a vacant CSpace slot.
/// R4–R6 are zero. Return the detached reply handle in R3.
pub const REPLY_DETACH: u64 = 0x107;
/// R2 names a detached Reply. R3–R5 are the reply words and R6 is zero.
/// A successful send or a cancelled caller consumes the handle.
pub const REPLY_SEND: u64 = 0x108;

/// Reply to the regular token in R2 with words R3–R5, then receive on the
/// same Port. R6 names a capability for that Port with READ. The receive
/// waits indefinitely and returns the ordinary PORT_RECV register results.
pub const PORT_REPLY_RECV: u64 = 0x109;
/// R2 names a Port with WRITE. R3 is a pointer to an IPC-1 message record,
/// R4 its exact byte length, R5 the deadline (NO_DEADLINE for none), and
/// R6 the address of a `RecordOutput` reply descriptor or zero. COPY
/// transfers are retained until a receiver commits delivery. Return the
/// reply label in R3, its word count in R4 and its transfer count in R5.
pub const PORT_CALL_RECORD: u64 = 0x10a;
/// R2 names a Port with READ. R3 is the output-record address, R4 its byte
/// capacity, R5 points to four big-endian u32 destination CSpace indices (or
/// is zero when no transfers can be accepted), and R6 is the receive deadline
/// (NO_DEADLINE for none).
pub const PORT_RECV_RECORD: u64 = 0x10b;
/// R2 is a regular reply token of a record call. R3 is a pointer to the
/// IPC-1 reply record and R4 its exact byte length. R5–R6 are zero.
pub const PORT_REPLY_RECORD: u64 = 0x10d;
/// R2 names a detached Reply of a record call. R3–R6 are as for
/// PORT_REPLY_RECORD. Success, CALL_CANCELLED and BUFFER_TOO_SMALL consume it.
pub const REPLY_SEND_RECORD: u64 = 0x10e;
/// Reply to the regular token in R2 with the record at R3 of length R4,
/// then receive on the same Port. R5 names a capability for that Port with
/// READ and R6 points to a `RecordOutput` receive descriptor. The receive
/// waits indefinitely and returns the PORT_RECV_RECORD register results.
pub const PORT_REPLY_RECV_RECORD: u64 = 0x10f;

/// Label for a Signal received through a Port. Its reply token is zero.
pub const SIGNAL_LABEL: u64 = u64::MAX;
/// R2 names a Signal with WRITE. OR the bits in R3 into its pending word.
/// R4 through R6 are zero.
pub const SIGNAL_RAISE: u64 = 0x140;
/// R2 names an unbound Signal with READ. R3 is the receive deadline with
/// the same encoding as PORT_RECV (NO_DEADLINE for none). R4–R6 are zero. Returns
/// and clears the pending bits in R3, or waits for a raise.
pub const SIGNAL_WAIT: u64 = 0x141;
/// R2 names a Signal with WRITE. Clear the bits selected by R3.
/// Return the cleared bits in R3. R4 through R6 are zero.
pub const SIGNAL_CLEAR: u64 = 0x142;
/// R2 names a Signal with MANAGE, R3 a Port with READ, and R4 the badge.
/// R5 and R6 are zero. The binding persists until the Signal is closed.
pub const SIGNAL_BIND: u64 = 0x143;

/// R2 names a bound Signal with MANAGE. R3 is the absolute monotonic
/// deadline in nanoseconds. Zero expires immediately and u64::MAX disarms.
/// R4 through R6 are zero.
pub const SIGNAL_ARM: u64 = 0x144;
/// The bit ORed into a Signal's pending word on timer expiration.
pub const SIGNAL_TIMER_BIT: u64 = 1;
/// Attach a source to a bound Signal. R2 requires MANAGE. R3 names a Pool
/// with QUERY and R4 the threshold in bytes (SIG-6), or R3 names a Port
/// with READ and R4 is zero for its no-senders condition (SIG-7). R5–R6
/// are zero. Use zero in R3–R4 to detach the source. One source at a time.
pub const SIGNAL_SOURCE: u64 = 0x145;
/// The bit raised when the uncommitted Pool quota reaches its threshold.
pub const SIGNAL_POOL_BIT: u64 = 1 << 1;
/// The bit raised when a Port's count of send capabilities (WRITE without
/// READ) falls to zero, and on attach when it is already zero (SIG-7).
pub const SIGNAL_NO_SENDERS_BIT: u64 = 1 << 2;

/// R2 names a Thread with MANAGE. R3 names a Port with WRITE, R4 sets
/// the fault action ceiling, and R5–R6 are zero. Zero in R3–R4 unbinds.
/// Binding changes affect subsequent faults.
pub const THREAD_SET_FAULT: u64 = 0xc6;
/// R2 names a Thread with QUERY. Returns its most recent fault status
/// and generation in R3 and R4. Generation zero means no fault. WOULD_BLOCK
/// means a reply is pending, OK means the Thread resumed, FAULT means the
/// handler left it stopped, and HANDLER_UNAVAILABLE means delivery failed.
pub const THREAD_FAULT_STATUS: u64 = 0xce;
/// R2 names a Thread with QUERY. R3–R6 are zero. Returns WOULD_BLOCK until
/// teardown completes, then returns the terminal outcome in R3–R5.
pub const THREAD_EXIT_INFO: u64 = 0xcf;

/// R2 is a fault reply token. R3–R6 are zero. Return the faulting
/// instruction address, fault page base and syndrome in R3–R5. Consult the
/// receive flags for address validity. On z/Architecture the syndrome has
/// the program interruption identification in bits 0–31 and DXC/VXC,
/// when defined, in bits 32–39, counted from the least significant bit.
pub const FAULT_INFO: u64 = 0x104;
/// R2 is a fault reply token. R3 is the action and R4–R6 are a versioned
/// Edits frame for RESUME_WITH_EDITS, or all zero for other actions.
pub const FAULT_REPLY: u64 = 0x105;

/// R2 names a live fault reply with RETRY. R3 names the faulting Space
/// with MANAGE, R4 the Region, R5 the page-aligned Region offset, and R6
/// the mapping rights. Install one missing page and retry the instruction.
pub const FAULT_MAP_RETRY: u64 = 0x10c;

/// Wait on an aligned, initialized 64-bit Region word. R2 requires READ,
/// R3 holds the byte offset and R4 the expected value. R5–R6 are zero.
pub const FUTEX_WAIT: u64 = 0x160;
/// Wake waiters on the Region word at R3. R2 requires WRITE, R4 sets
/// the maximum count and R5–R6 are zero. Return the number woken in R3.
pub const FUTEX_WAKE: u64 = 0x161;
/// Call again to wake more waiters when the returned batch reaches this size.
pub const FUTEX_WAKE_MAX: u64 = 64;

/// R2 names a Device with QUERY and R3–R6 are zero. Return the CSS
/// discovery snapshot in the format defined by `device::CssDeviceInfo`.
pub const DEVICE_CSS_INFO: u64 = 0x180;
/// Bind a Device (MANAGE) to a Port (READ) in R3 with badge R4.
pub const DEVICE_BIND: u64 = 0x181;
/// Consume the completed result of a Device (READ) ticket in R3.
pub const TRANSFER_QUERY: u64 = 0x183;
/// Request cancellation for a Device (WRITE) ticket in R3.
pub const TRANSFER_CANCEL: u64 = 0x184;
/// Fence a Device (MANAGE) and release its Port binding if quiescent.
pub const DEVICE_FENCE: u64 = 0x185;
/// Pin a Device (MANAGE) DMA binding. R3–R6 are Region, offset, length,
/// and direction. R3 returns an opaque binding token scoped to this CSpace.
pub const DEVICE_MAP_DMA: u64 = 0x186;
/// Release an idle DMA binding. R2 is a Device (MANAGE), R3 its token.
pub const DEVICE_UNMAP_DMA: u64 = 0x187;
/// Recover a quarantined Device (MANAGE) after matching hardware status.
/// R3–R6 are zero. Retry NOT_QUIESCENT after the channel makes progress.
pub const DEVICE_RESET: u64 = 0x188;
/// Derive a 3390 Device capability. R3 is the destination CSpace slot,
/// R4 the attenuated rights, R5 the first linear track and R6 the track count.
/// R2 requires DUP. Return the derived handle in R3.
pub const DEVICE_DERIVE_EXTENT: u64 = 0x189;
/// Enable unsolicited CSS status delivery to the existing Device binding.
pub const DEVICE_LISTEN: u64 = 0x18A;
/// Consume coalesced unsolicited CSS unit status from a listening Device.
pub const DEVICE_EVENTS: u64 = 0x18B;
/// Submit a logical operation on a Device (WRITE). R3 is the operation,
/// R4 the optional buffer address and R5 its byte count. R6 supplies a
/// nonzero relative transfer timeout in nanoseconds. R3 returns a ticket.
/// Selector 0x182, a submit with a fixed timeout, is retired and returns
/// UNSUPPORTED.
pub const DEVICE_SUBMIT_TIMED: u64 = 0x18C;
/// R2 names a Device with QUERY and R3–R6 are zero. Return the
/// guest-visible interface and submission modes as `device::DeviceInfo`.
pub const DEVICE_QUERY: u64 = 0x18D;
/// R2 names a DeviceInventory with QUERY. R3 is the inclusive CSS cursor
/// (set << 16 | subchannel), and R4–R6 are zero. Return the scan result
/// described by `device::CssScan` in R3–R5.
pub const DEVICE_CSS_SCAN: u64 = 0x18E;
/// R2 names a DeviceInventory with MANAGE. R3 is the funding Pool, R4
/// the destination slot, R5 the CSS identity and R6 the expected device
/// number. Return the new Device handle in R3.
pub const DEVICE_CSS_ACQUIRE: u64 = 0x18F;

/// Takes no arguments. Return discovered CPUs, online CPUs and the BSP's
/// logical CPU index in R3 through R5.
pub const CPU_SUMMARY: u64 = 0x1c3;
/// Takes a logical CPU index in R3. R2 and R4–R6 must be zero. R3 returns
/// hardware address (bits 0–15), discovery evidence (16–23), engine
/// type (24–31), and the online bit (32). R4 encodes drawer, book, socket,
/// core group and SMT index in ascending byte positions when STSI supplied
/// placement. Bit positions are counted from the least significant bit.
pub const CPU_TOPOLOGY: u64 = 0x1c4;
/// R2 names the Machine capability with MANAGE, R3 the stop code (at most
/// u32::MAX), R4–R6 zero. Never returns on success (FLT-9).
pub const MACHINE_STOP: u64 = 0x1c5;

/// R2 names the funding Pool with MANAGE. R3 is the Space with ATTACH, R4
/// the CSpace with MANAGE, R5 the destination slot. R6 bits 0–31 are the
/// Task rights and bit 32 is [`TASK_KEEP_CSPACE`]. Without that flag the
/// CSpace handle is consumed, with it the handle stays live (TASK-4).
pub const TASK_CREATE: u64 = 0xd0;
/// R6 flag of TASK_CREATE: keep the CSpace handle and bind the CSpace.
pub const TASK_KEEP_CSPACE: u64 = 1 << 32;
/// R2 names a Thread to admit (MANAGE), R3 the Task (ADMIT), R4 the Budget
/// (MANAGE), and R5 the InitialRegisters pointer. R6 is zero.
pub const THREAD_CONFIG_TASK: u64 = 0xd1;
/// R2 names a Task with MANAGE. Begin closing it and return on admission.
pub const TASK_CLOSE: u64 = 0xd2;
/// R2 names a Task with QUERY. Return state, member count, and zero.
pub const TASK_INFO: u64 = 0xd3;
/// R2 names a Budget with QUERY, or is `ACTIVE_BUDGET` for the Budget the
/// caller is charged to. R3–R6 are zero. Return the Budget's deferral count
/// in R3 (BUD-11), its priority ceiling in R4 and zero in R5.
pub const BUDGET_INFO: u64 = 0xd4;
/// The Budget the calling Thread is charged to, which the root task cannot
/// name by a handle (BUD-7). See `ACTIVE_CSPACE` for the shared convention.
pub const ACTIVE_BUDGET: Handle = Handle::from_raw(0);

use crate::object::Handle;
#[cfg(feature = "userspace")]
use crate::status::StatusCode;
#[cfg(feature = "userspace")]
use core::arch::asm;

#[cfg(feature = "userspace")]
pub fn call_registers(
    selector: u64,
    argument: u64,
    args: [u64; 4],
) -> Result<[u64; 4], StatusCode> {
    let [arg0, arg1, arg2, arg3] = args;
    let status: u64;
    let (value0, value1, value2, value3);
    unsafe {
        asm!(
            "svc 0",
            lateout("r0") _,
            inlateout("r1") selector => _,
            inlateout("r2") argument => status,
            inlateout("r3") arg0 => value0,
            inlateout("r4") arg1 => value1,
            inlateout("r5") arg2 => value2,
            inlateout("r6") arg3 => value3,
            options(nostack),
        );
    }
    let status = StatusCode::from_raw(status as u32);
    if status.is_success() {
        Ok([value0, value1, value2, value3])
    } else {
        Err(status)
    }
}

#[cfg(feature = "userspace")]
pub fn call(selector: u64, handle: Handle, args: [u64; 4]) -> Result<[u64; 3], StatusCode> {
    let [value0, value1, value2, _] = call_registers(selector, handle.raw(), args)?;
    Ok([value0, value1, value2])
}

#[cfg(feature = "userspace")]
pub fn exit(value: u64) -> ! {
    unsafe {
        asm!(
            "svc 0",
            ".short 0",
            in("r1") THREAD_EXIT,
            in("r2") 0_u64,
            in("r3") value,
            in("r4") 0_u64,
            in("r5") 0_u64,
            in("r6") 0_u64,
            options(noreturn, nostack),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::Rights;

    #[test]
    fn space_map_count_occupies_the_high_word() {
        assert_eq!(space_map_rights(Rights::READ, 0), 1);
        assert_eq!(
            space_map_rights(Rights::READ | Rights::WRITE, 3),
            (3 << 32) | 3
        );
        assert_eq!(space_map_rights(Rights::READ, u32::MAX) >> 32, u64::from(u32::MAX));
    }

    #[test]
    fn occupant_growth_flag_is_outside_the_object_type() {
        assert_eq!(ACTIVE_CSPACE.raw(), 0);
        assert_eq!(CSPACE_OCCUPANT_GROWTH >> 32, 1);
        assert_eq!(CSPACE_OCCUPANT_GROWTH as u32, 0);
        let kind = crate::object::ObjectType::CSpace as u64;
        assert_eq!(
            crate::object::ObjectType::from_raw((kind | CSPACE_OCCUPANT_GROWTH) & !CSPACE_OCCUPANT_GROWTH),
            Some(crate::object::ObjectType::CSpace)
        );
        assert_eq!(crate::object::ObjectType::from_raw(kind | CSPACE_OCCUPANT_GROWTH), None);
    }

    #[test]
    fn task_keep_flag_is_outside_the_rights_word() {
        assert_eq!(TASK_KEEP_CSPACE >> 32, 1);
        assert_eq!(TASK_KEEP_CSPACE as u32, 0);
    }

    #[test]
    fn signal_source_bits_are_distinct() {
        assert_eq!(SIGNAL_TIMER_BIT & SIGNAL_POOL_BIT, 0);
        assert_eq!((SIGNAL_TIMER_BIT | SIGNAL_POOL_BIT) & SIGNAL_NO_SENDERS_BIT, 0);
    }
}
