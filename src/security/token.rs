//! Process and thread security token manipulation.

use std::{marker::PhantomData, mem, ptr, slice};

use windows::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GetLastError, HANDLE, LUID,
            SetLastError, WIN32_ERROR,
        },
        Security::{
            AdjustTokenPrivileges, DuplicateTokenEx, GetSidSubAuthority, GetSidSubAuthorityCount,
            GetTokenInformation, ImpersonateLoggedOnUser, IsTokenRestricted, IsValidSid,
            IsWellKnownSid, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, RevertToSelf,
            SE_PRIVILEGE_ENABLED, SID_AND_ATTRIBUTES, SecurityImpersonation, SetTokenInformation,
            TOKEN_ACCESS_MASK, TOKEN_ADJUST_PRIVILEGES, TOKEN_ALL_ACCESS, TOKEN_ELEVATION,
            TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES,
            TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenGroups, TokenImpersonation,
            TokenIntegrityLevel, TokenPrimary, TokenPrivileges, TokenSessionId, TokenUser,
            WELL_KNOWN_SID_TYPE,
        },
        System::{
            SystemServices::{MAXIMUM_ALLOWED, SE_GROUP_ENABLED, SE_GROUP_USE_FOR_DENY_ONLY},
            Threading::{
                GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_INFORMATION,
            },
        },
    },
    core::PCWSTR,
};

use super::{guard::HandleGuard, privilege::Privilege, sid::Sid, win32};
use crate::{elevation::ElevationReport, error::ElevateError};

/// Target token type when duplicating an existing security token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenType {
    /// Primary token for launching new process instances.
    Primary,
    /// Impersonation token for thread-level security context borrowing.
    Impersonation,
}

/// Strongly-typed RAII guard holding an open process or thread token handle.
#[derive(Debug)]
pub struct Token {
    handle: HANDLE,
    report: Option<ElevationReport>,
}

impl Drop for Token {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

impl Token {
    /// Open the token belonging to the current application process.
    pub(crate) fn current() -> Result<Self, ElevateError> {
        let mut handle = HANDLE::default();
        win32!(OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &raw mut handle
        ))?;
        Ok(Self::from_raw(handle))
    }

    /// Open the security token belonging to an arbitrary running process by PID.
    pub(crate) fn from_pid(pid: u32) -> Result<Self, ElevateError> {
        let process = HandleGuard(win32!(OpenProcess(PROCESS_QUERY_INFORMATION, false, pid))?);
        let mut token = HANDLE::default();
        win32!(OpenProcessToken(
            process.0,
            TOKEN_ACCESS_MASK(MAXIMUM_ALLOWED),
            &raw mut token
        ))?;
        Ok(Self::from_raw(token))
    }

    /// Open the security token belonging to an already opened process handle.
    pub(crate) fn from_process_handle(process: HANDLE) -> Result<Self, ElevateError> {
        let mut token = HANDLE::default();
        win32!(OpenProcessToken(
            process,
            TOKEN_ACCESS_MASK(MAXIMUM_ALLOWED),
            &raw mut token
        ))?;
        Ok(Self::from_raw(token))
    }

    /// Borrow the underlying raw Win32 `HANDLE`.
    pub const fn as_raw(&self) -> HANDLE {
        self.handle
    }

    /// Returns the elevation audit report associated with this token, if available.
    #[must_use]
    pub const fn report(&self) -> Option<&ElevationReport> {
        self.report.as_ref()
    }

    /// Attach an elevation audit report by taking ownership of the token.
    #[must_use]
    pub(crate) fn with_report(mut self, report: ElevationReport) -> Self {
        self.report = Some(report);
        self
    }

    /// Construct a new Token instance wrapping a raw handle without provenance metadata.
    pub(crate) fn from_raw(handle: HANDLE) -> Self {
        Self {
            handle,
            report: None,
        }
    }

    /// Duplicate this token as either a Primary or Impersonation token.
    pub(crate) fn duplicate(&self, token_type: TokenType) -> Result<Self, ElevateError> {
        let access = match token_type {
            TokenType::Primary => TOKEN_ALL_ACCESS,
            TokenType::Impersonation => TOKEN_ACCESS_MASK(MAXIMUM_ALLOWED),
        };
        let raw_type = match token_type {
            TokenType::Primary => TokenPrimary,
            TokenType::Impersonation => TokenImpersonation,
        };

        let mut dup = HANDLE::default();
        win32!(DuplicateTokenEx(
            self.handle,
            access,
            None,
            SecurityImpersonation,
            raw_type,
            &raw mut dup
        ))?;
        Ok(Self {
            handle: dup,
            report: self.report.clone(),
        })
    }

    /// Enable the specified administrative privileges on this token.
    pub(crate) fn enable_privileges(&self, privileges: &[Privilege]) -> Result<(), ElevateError> {
        for &privilege in privileges {
            let mut luid = LUID::default();
            win32!(LookupPrivilegeValueW(
                PCWSTR::null(),
                privilege.as_pcwstr(),
                &raw mut luid
            ))?;

            let privileges = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };

            unsafe { SetLastError(WIN32_ERROR(0)) };
            win32!(AdjustTokenPrivileges(
                self.handle,
                false,
                Some(ptr::from_ref(&privileges)),
                mem::size_of::<TOKEN_PRIVILEGES>() as u32,
                None,
                None,
            ))?;

            if unsafe { GetLastError() } != ERROR_SUCCESS {
                return Err(ElevateError::PrivilegeNotHeld {
                    privilege: privilege.as_str(),
                });
            }
        }
        Ok(())
    }

    /// Check whether this token is running with elevated Administrator privileges.
    pub(crate) fn is_elevated_admin(&self) -> Result<bool, ElevateError> {
        let mut elevation = TOKEN_ELEVATION::default();
        let mut bytes_needed = 0u32;

        win32!(GetTokenInformation(
            self.handle,
            TokenElevation,
            Some(ptr::from_mut(&mut elevation).cast()),
            mem::size_of::<TOKEN_ELEVATION>() as u32,
            &raw mut bytes_needed
        ))?;

        Ok(elevation.TokenIsElevated != 0)
    }

    /// Checks whether this token is restricted.
    pub(crate) fn is_restricted(&self) -> Result<bool, ElevateError> {
        unsafe { SetLastError(WIN32_ERROR(0)) };
        match unsafe { IsTokenRestricted(self.handle) } {
            Ok(()) => Ok(true),
            Err(source) => {
                let err = unsafe { GetLastError() };
                if err == ERROR_SUCCESS {
                    Ok(false)
                } else {
                    Err(ElevateError::Win32 {
                        operation: "IsTokenRestricted",
                        source,
                    })
                }
            }
        }
    }

    /// Reads this token's mandatory integrity level (e.g. Medium `0x2000`, High `0x3000`, System `0x4000`).
    ///
    /// Why this looks like SID parsing instead of reading a simple number:
    ///   Windows doesn't return integrity level as a plain integer; it wraps it inside a
    ///   special SID shaped like `S-1-16-<level>` (for example, `S-1-16-16384` for `SYSTEM`,
    ///   where `16384` == `0x4000`).
    ///
    ///   How we extract `<level>` from the `TOKEN_MANDATORY_LABEL` buffer:
    ///   1. Check `sid` is non-null and passes `IsValidSid()`
    ///   2. Read `count` via `GetSidSubAuthorityCount()` (number of segments after `S-1-16-`)
    ///   3. Make sure `count > 0` (otherwise `count - 1` would underflow)
    ///   4. Grab the very last segment (`count - 1`) via `GetSidSubAuthority()`—that's the level RID
    ///
    ///   (If any of these pointer/bounds checks fail, the SID from Windows is malformed -> `InvalidSid`)
    pub(crate) fn integrity_level(&self) -> Result<u32, ElevateError> {
        let buf = self.query_info_buffer(TokenIntegrityLevel)?;
        let label: &TOKEN_MANDATORY_LABEL = Self::cast_buffer(&buf);
        let sid = label.Label.Sid;
        if sid.0.is_null() {
            return Err(ElevateError::InvalidSid);
        }

        let is_valid = unsafe { IsValidSid(sid) }.as_bool();
        if !is_valid {
            return Err(ElevateError::InvalidSid);
        }

        let count_ptr = unsafe { GetSidSubAuthorityCount(sid) };
        if count_ptr.is_null() {
            return Err(ElevateError::InvalidSid);
        }

        let count = unsafe { *count_ptr };
        if count == 0 {
            return Err(ElevateError::InvalidSid);
        }

        let sub_auth_ptr = unsafe { GetSidSubAuthority(sid, count as u32 - 1) };
        if sub_auth_ptr.is_null() {
            return Err(ElevateError::InvalidSid);
        }

        Ok(unsafe { *sub_auth_ptr })
    }

    /// Check whether a specific privilege is held (present) on this security token.
    pub(crate) fn has_privilege_present(&self, privilege: Privilege) -> Result<bool, ElevateError> {
        let mut luid = LUID::default();
        win32!(LookupPrivilegeValueW(
            PCWSTR::null(),
            privilege.as_pcwstr(),
            &raw mut luid
        ))?;

        let buf = self.query_info_buffer(TokenPrivileges)?;
        let privs: &TOKEN_PRIVILEGES = Self::cast_buffer(&buf);
        let count = privs.PrivilegeCount as usize;
        if count == 0 {
            return Ok(false);
        }

        let privs_offset = mem::offset_of!(TOKEN_PRIVILEGES, Privileges);
        let privs_ptr = unsafe {
            ptr::from_ref(privs)
                .byte_add(privs_offset)
                .cast::<LUID_AND_ATTRIBUTES>()
        };
        let slice = unsafe { slice::from_raw_parts(privs_ptr, count) };
        Ok(slice.iter().any(|p| p.Luid == luid))
    }

    /// Query the Windows Terminal Services (Remote Desktop) Session ID associated with this token.
    pub(crate) fn session_id(&self) -> Result<u32, ElevateError> {
        let mut session_id = 0u32;
        let mut bytes_needed = 0u32;
        win32!(GetTokenInformation(
            self.handle,
            TokenSessionId,
            Some(ptr::from_mut(&mut session_id).cast()),
            mem::size_of::<u32>() as u32,
            &raw mut bytes_needed
        ))?;
        Ok(session_id)
    }

    /// Reassign the Windows Session ID of this token (`TokenSessionId`).
    pub(crate) fn set_session_id(&self, session_id: u32) -> Result<(), ElevateError> {
        win32!(SetTokenInformation(
            self.handle,
            TokenSessionId,
            ptr::from_ref(&session_id).cast(),
            mem::size_of::<u32>() as u32
        ))?;
        Ok(())
    }

    /// Execute a closure under the impersonated security context of this token.
    pub(crate) fn with_impersonation<F, R>(&self, f: F) -> Result<R, ElevateError>
    where
        F: FnOnce() -> Result<R, ElevateError>,
    {
        let _guard = self.impersonate()?;
        f()
    }

    pub(crate) fn impersonate(&self) -> Result<ImpersonationGuard, ElevateError> {
        win32!(ImpersonateLoggedOnUser(self.handle))?;
        Ok(ImpersonationGuard {
            _marker: PhantomData,
        })
    }

    /// Query the user account SID string (`TokenUser`) associated with this token.
    pub(crate) fn user_sid(&self) -> Result<String, ElevateError> {
        let buf = self.query_info_buffer(TokenUser)?;
        let user: &TOKEN_USER = Self::cast_buffer(&buf);
        Sid::string_from_raw(user.User.Sid)
    }

    /// Check whether this token holds membership in the specified string SID.
    pub fn has_sid(&self, sid: PCWSTR) -> Result<bool, ElevateError> {
        let sid = Sid::parse(sid)?;
        let buf = self.query_info_buffer(TokenGroups)?;

        let groups: &TOKEN_GROUPS = Self::cast_buffer(&buf);
        let count = groups.GroupCount as usize;
        if count == 0 {
            return Ok(false);
        }

        let groups_offset = mem::offset_of!(TOKEN_GROUPS, Groups);
        let groups_ptr = unsafe {
            ptr::from_ref(groups)
                .byte_add(groups_offset)
                .cast::<SID_AND_ATTRIBUTES>()
        };
        let slice = unsafe { slice::from_raw_parts(groups_ptr, count) };

        for group in slice {
            if unsafe { Sid::equal(group.Sid, sid.as_raw()) }? {
                let attrs = group.Attributes;
                let is_enabled = (attrs & (SE_GROUP_ENABLED as u32)) != 0;
                let is_deny_only = (attrs & (SE_GROUP_USE_FOR_DENY_ONLY as u32)) != 0;

                if is_enabled && !is_deny_only {
                    return Ok(true);
                }
            }
        }

        Ok(false)
    }

    /// Fetches variable-size token info (like groups or privileges) from Windows.
    ///
    /// We don't know how big the list is beforehand, so we call `GetTokenInformation` twice:
    ///   - First with an empty (`None`, 0-byte) buffer on purpose—Windows fails with
    ///     `ERROR_INSUFFICIENT_BUFFER` and tells us the exact `bytes_needed`.
    ///   - Then we allocate the buffer and call it again to actually copy the data in.
    ///
    /// Why `Vec<usize>` and `div_ceil` instead of `Vec<u8>`:
    ///   Callers later cast this buffer directly into Win32 structs like `TOKEN_USER`:
    ///
    ///   ```text
    ///   struct TOKEN_USER { User: SID_AND_ATTRIBUTES }
    ///   struct SID_AND_ATTRIBUTES {
    ///       Sid: PSID,       // <-- 8-byte pointer on 64-bit (dictates struct alignment!)
    ///       Attributes: u32, // <-- 4-byte int
    ///   }
    ///   ```
    ///
    ///   Almost none of these structs are pure `u8` bytes—they are a mix of `u32`, `u64`, and
    ///   pointers. Because a struct's alignment is dictated by its largest field (the pointer,
    ///   which is `usize` width), casting a 1-byte-aligned `Vec<u8>` via `&*buf.as_ptr().cast::<T>()`
    ///   is like trying to jam an 8-byte plug into a misaligned 1-byte socket—it triggers UB or a
    ///   misaligned panic on cast. Allocating `Vec<usize>` matches pointer alignment in one shot,
    ///   cleanly covering all of these mixed structs.
    ///
    ///   Because `vec![0; count]` allocates in `usize` blocks rather than single bytes, we divide
    ///   `bytes_needed` by `size_of::<usize>()` and round up with `div_ceil`. For example, if
    ///   Windows asks for 20 bytes on 64-bit, 20 / 8 gives 2 blocks (only 16 bytes—too small!),
    ///   whereas `div_ceil` sees the leftover 4 bytes and adds 1 extra block (3 blocks = 24 bytes)
    ///   so it always fits.
    fn query_info_buffer(
        &self,
        class: TOKEN_INFORMATION_CLASS,
    ) -> Result<Vec<usize>, ElevateError> {
        let mut bytes_needed = 0u32;

        unsafe {
            SetLastError(WIN32_ERROR(0));
            let _ = GetTokenInformation(self.handle, class, None, 0, &raw mut bytes_needed);
            if GetLastError() != ERROR_INSUFFICIENT_BUFFER {
                return Err(ElevateError::Win32 {
                    operation: "GetTokenInformation (probe size)",
                    source: windows::core::Error::from_thread(),
                });
            }
        }

        if bytes_needed == 0 {
            return Err(ElevateError::InvalidTokenBuffer);
        }

        let count = (bytes_needed as usize).div_ceil(mem::size_of::<usize>());
        let mut buf = vec![0; count];

        win32!(GetTokenInformation(
            self.handle,
            class,
            Some(buf.as_mut_ptr().cast()),
            bytes_needed,
            &raw mut bytes_needed
        ))?;

        Ok(buf)
    }

    /// Checks whether the user SID associated with this token matches a specific well-known SID type.
    pub(crate) fn is_well_known_user(
        &self,
        sid_type: WELL_KNOWN_SID_TYPE,
    ) -> Result<bool, ElevateError> {
        let buf = self.query_info_buffer(TokenUser)?;
        let user: &TOKEN_USER = Self::cast_buffer(&buf);
        let sid = user.User.Sid;

        if sid.0.is_null() || !unsafe { IsValidSid(sid) }.as_bool() {
            return Err(ElevateError::InvalidSid);
        }

        Ok(unsafe { IsWellKnownSid(sid, sid_type) }.as_bool())
    }

    /// Cast an aligned usize buffer reference into the target token information struct reference.
    #[inline]
    fn cast_buffer<T>(buf: &[usize]) -> &T {
        debug_assert!(
            mem::size_of_val(buf) >= mem::size_of::<T>(),
            "Buffer too small for requested struct cast"
        );

        unsafe { &*buf.as_ptr().cast::<T>() }
    }
}

/// RAII guard that reverts thread impersonation back to the original caller on drop.
pub(crate) struct ImpersonationGuard {
    // Thread impersonation is per-OS-thread, so this guard must never be sent to another
    // thread to drop (which would leave the original thread stuck as `SYSTEM`).
    // `*const ()` opts out of `Send` and `Sync` at compile time.
    _marker: PhantomData<*const ()>,
}

impl Drop for ImpersonationGuard {
    fn drop(&mut self) {
        // If `RevertToSelf` fails, this thread is still silently running as `SYSTEM`.
        // Keeping going (or panicking/unwinding) would run user/cleanup code with `SYSTEM`
        // privileges, so aborting the process right here is the only safe thing to do.
        if unsafe { RevertToSelf() }.is_err() {
            std::process::abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::core::w;
    static_assertions::assert_not_impl_any!(ImpersonationGuard: Send, Sync);

    #[test]
    fn current_token_opens_successfully() {
        let current_token = Token::current();
        assert!(
            current_token.is_ok(),
            "Opening the current process token should always succeed"
        );
    }

    #[test]
    fn current_token_session_id_is_valid() {
        let current_token = Token::current().unwrap();
        let session = current_token.session_id();
        assert!(session.is_ok(), "Reading session ID must not fail");
    }

    #[test]
    fn current_token_user_sid_is_nonempty_and_valid() {
        let current_token = Token::current().unwrap();
        let sid = current_token.user_sid().unwrap();
        assert!(
            sid.starts_with("S-1-"),
            "User SID must be a valid SID string starting with S-1-, got: {sid}"
        );
    }

    #[test]
    fn is_elevated_admin_matches_integrity_level() {
        let current_token = Token::current().unwrap();

        let is_admin = current_token.is_elevated_admin().unwrap();
        let integrity_level = current_token.integrity_level().unwrap();

        if is_admin {
            assert!(
                integrity_level >= 0x3000,
                "Elevated admin must possess High/System integrity level (>= 0x3000), got: 0x{integrity_level:04X}"
            );
        } else {
            assert!(
                integrity_level < 0x3000,
                "Non-elevated user must possess Medium or lower integrity level (< 0x3000), got: 0x{integrity_level:04X}"
            );
        }
    }

    #[test]
    fn current_token_is_not_restricted() {
        let current_token = Token::current().unwrap();

        let is_restricted = current_token.is_restricted().unwrap();
        assert!(
            !is_restricted,
            "Current development/test process should not be a restricted token"
        );
    }

    #[test]
    fn has_sid_with_bogus_sid_returns_false() {
        let current_token = Token::current().unwrap();
        let has = current_token
            .has_sid(w!("S-1-5-80-0-0-0-0-999999"))
            .unwrap();
        assert!(
            !has,
            "Token should not claim membership in a fake, non-existent SID"
        );
    }
}
