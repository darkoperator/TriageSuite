//! The NTFS self-relative security descriptor, as MFT 2026.10.4 reads it
//! (`MFT/Attributes/SKSecurityDescriptor.cs`, `xACLRecord.cs`,
//! `ACERecord.cs`, and the SID helpers in `Helpers.cs`).
//!
//! Every offset, size and count here comes from the data, which a damaged or
//! crafted `$SDS` can set to anything. Upstream bounds most of them (the
//! 2026.10 rewrite) and throws on the rest; each accessor here answers with an
//! absent value (`""`, `None`, 0) where upstream would throw.

use std::fmt;

use crate::dotnet::{flags_to_string, ACE_FLAGS, ACE_MASKS, SD_CONTROL};
use crate::sds::SdsEntry;

/// `Helpers.ConvertHexStringToSidString`: `S-{revision}-{authority}` and then
/// as many little-endian subauthorities as the count byte says and the bytes
/// hold. `""` for fewer than 8 bytes.
pub fn sid_to_string(bytes: &[u8]) -> String {
    let Some(header) = bytes.get(..8) else {
        return String::new();
    };
    let authority = header
        .get(2..8)
        .unwrap_or_default()
        .iter()
        .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    let mut sid = format!("S-{}-{authority}", header[0]);
    let count = usize::from(header[1]).min(bytes.len().saturating_sub(8) / 4);
    for chunk in bytes
        .get(8..)
        .unwrap_or_default()
        .as_chunks::<4>()
        .0
        .iter()
        .take(count)
    {
        sid.push('-');
        sid.push_str(&u32::from_le_bytes(*chunk).to_string());
    }
    sid
}

/// `SkSecurityDescriptor`: a self-relative security descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityDescriptor {
    pub raw: Vec<u8>,
}

impl SecurityDescriptor {
    /// `None` when `raw` is shorter than the 0x14-byte header: upstream's
    /// constructor reads the DACL offset at 0x10 and throws.
    pub fn parse(raw: &[u8]) -> Option<SecurityDescriptor> {
        (raw.len() >= 0x14).then(|| SecurityDescriptor { raw: raw.to_vec() })
    }

    pub fn revision(&self) -> u8 {
        self.raw.first().copied().unwrap_or(0)
    }

    pub fn control(&self) -> u16 {
        read_u16(&self.raw, 2).unwrap_or(0)
    }

    pub fn owner_offset(&self) -> u32 {
        read_u32(&self.raw, 4).unwrap_or(0)
    }

    pub fn group_offset(&self) -> u32 {
        read_u32(&self.raw, 8).unwrap_or(0)
    }

    pub fn sacl_offset(&self) -> u32 {
        read_u32(&self.raw, 0x0C).unwrap_or(0)
    }

    pub fn dacl_offset(&self) -> u32 {
        read_u32(&self.raw, 0x10).unwrap_or(0)
    }

    pub fn owner_sid(&self) -> String {
        self.sid_at(self.owner_offset())
    }

    pub fn group_sid(&self) -> String {
        self.sid_at(self.group_offset())
    }

    /// Present when `SeDaclPresent` is set and the ACL has a size.
    pub fn dacl(&self) -> Option<Acl> {
        self.acl_at(0x0004, self.dacl_offset(), AclKind::Discretionary)
    }

    /// Present when `SeSaclPresent` is set and the ACL has a size.
    pub fn sacl(&self) -> Option<Acl> {
        self.acl_at(0x0010, self.sacl_offset(), AclKind::Security)
    }

    fn acl_at(&self, present: u16, offset: u32, kind: AclKind) -> Option<Acl> {
        if self.control() & present != present {
            return None;
        }
        let size = self.acl_size(offset);
        if size == 0 {
            return None;
        }
        let raw = slice(&self.raw, offset, size)?.to_vec();
        Some(Acl { raw, kind })
    }

    /// `AclSize`: the u16 at +2 of the ACL, cut to the end of the descriptor;
    /// 0 when there is none.
    fn acl_size(&self, offset: u32) -> usize {
        let len = self.raw.len();
        let Ok(at) = usize::try_from(offset) else {
            return 0;
        };
        if at == 0 || len < 0x14 || at > len - 4 {
            return 0;
        }
        let declared = read_u16(&self.raw, at + 2).map_or(0, usize::from);
        declared.min(len - at)
    }

    /// `SidSize`: 8 bytes plus 4 per subauthority, cut to the end of the
    /// descriptor; 0 when there is none.
    fn sid_size(&self, offset: u32) -> usize {
        let len = self.raw.len();
        let Ok(at) = usize::try_from(offset) else {
            return 0;
        };
        if at == 0 || len < 0x14 || at > len - 8 {
            return 0;
        }
        let count = self.raw.get(at + 1).map_or(0, |&c| usize::from(c));
        (8 + 4 * count).min(len - at)
    }

    fn sid_at(&self, offset: u32) -> String {
        let size = self.sid_size(offset);
        if size == 0 {
            return String::new();
        }
        slice(&self.raw, offset, size).map_or_else(String::new, sid_to_string)
    }
}

/// `XAclRecord.AclTypeEnum`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclKind {
    Security,
    Discretionary,
}

impl fmt::Display for AclKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AclKind::Security => "Security",
            AclKind::Discretionary => "Discretionary",
        })
    }
}

/// `XAclRecord`: an access control list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acl {
    pub raw: Vec<u8>,
    pub kind: AclKind,
}

impl Acl {
    /// The u16 at 4; 0 for an ACL shorter than 6 bytes (T22 Ruling R10:
    /// upstream throws there for any non-empty ACL).
    pub fn ace_count(&self) -> u16 {
        read_u16(&self.raw, 4).unwrap_or(0)
    }

    /// `AceRecords`: from offset 8, up to `ace_count` ACEs, each sized by the
    /// u16 at its +2. Stops at an ACE whose header does not fit or whose size
    /// is under 8 or runs past the ACL.
    pub fn aces(&self) -> Vec<Ace> {
        let len = self.raw.len();
        let mut index = 8usize;
        let mut aces = Vec::new();
        for _ in 0..self.ace_count() {
            if index + 4 > len {
                break;
            }
            let size = read_u16(&self.raw, index + 2).map_or(0, usize::from);
            if size < 8 || size > len - index {
                break;
            }
            let Some(raw) = self.raw.get(index..index + size) else {
                break;
            };
            aces.push(Ace { raw: raw.to_vec() });
            index += size;
        }
        aces
    }

    pub fn revision(&self) -> u8 {
        self.raw.first().copied().unwrap_or(0)
    }

    pub fn size(&self) -> u16 {
        read_u16(&self.raw, 2).unwrap_or(0)
    }

    pub fn sbz1(&self) -> u8 {
        self.raw.get(1).copied().unwrap_or(0)
    }

    pub fn sbz2(&self) -> u16 {
        read_u16(&self.raw, 6).unwrap_or(0)
    }
}

/// `AceRecord.AceTypeEnum` names for the type bytes 0..=0x14.
const ACE_TYPES: [&str; 0x15] = [
    "AccessAllowed",
    "AccessDenied",
    "SystemAudit",
    "SystemAlarm",
    "AccessAllowedCompound",
    "AccessAllowedObject",
    "AccessDeniedObject",
    "SystemAuditObject",
    "SystemAlarmObject",
    "AccessAllowedCallback",
    "AccessDeniedCallback",
    "AccessAllowedCallbackObject",
    "AccessDeniedCallbackObject",
    "SystemAuditCallback",
    "SystemAlarmCallback",
    "SystemAuditCallbackObject",
    "SystemAlarmCallbackObject",
    "SystemMandatoryLabel",
    "SystemResourceAttribute",
    "SystemScopedPolicyId",
    "SystemProcessTrustLabel",
];

/// `AceRecord`: one access control entry, at least 8 bytes when it comes from
/// [`Acl::aces`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ace {
    pub raw: Vec<u8>,
}

impl Ace {
    /// The `AceTypeEnum` name of the type byte; `"Unknown"` past 0x14.
    pub fn ace_type(&self) -> &'static str {
        self.raw
            .first()
            .and_then(|&t| ACE_TYPES.get(usize::from(t)))
            .copied()
            .unwrap_or("Unknown")
    }

    pub fn flags(&self) -> u8 {
        self.raw.get(1).copied().unwrap_or(0)
    }

    pub fn size(&self) -> u16 {
        read_u16(&self.raw, 2).unwrap_or(0)
    }

    pub fn mask(&self) -> u32 {
        read_u32(&self.raw, 4).unwrap_or(0)
    }

    /// The trustee SID. It follows the header and mask at 8; an object ACE
    /// has 4 bytes of object flags there first, then one GUID per flag bit
    /// set (bits 0 and 1). The SID's own count limits what is read, so
    /// callback application data after it is ignored.
    pub fn sid(&self) -> String {
        let len = self.raw.len();
        let start = match self.raw.first() {
            Some(0x5 | 0x6 | 0x7 | 0x8 | 0xB | 0xC | 0xF | 0x10) => {
                let Some(flags) = read_u32(&self.raw, 8) else {
                    return String::new();
                };
                0xC + 16 * (flags & 1) as usize + 16 * ((flags & 2) >> 1) as usize
            }
            _ => 8,
        };
        let end = usize::from(self.size()).min(len);
        match end.checked_sub(start) {
            Some(length) if length >= 8 => self
                .raw
                .get(start..end)
                .map_or_else(String::new, sid_to_string),
            _ => String::new(),
        }
    }
}

/// The `SidTypeEnum` member name of `sid`, as
/// `Helpers.GetSidTypeFromSidString` classifies it: the exact matches, then,
/// for anything else, the `S-1-5-5-` logon-session prefix and the
/// `S-1-5-21-…-RID` well-known domain RIDs. `"UnknownOrUserSid"` otherwise.
pub fn sid_type_name(sid: &str) -> &'static str {
    if let Some(&(_, name)) = SID_CASES.iter().find(|(s, _)| *s == sid) {
        return name;
    }
    let mut name = "UnknownOrUserSid";
    if sid.starts_with("S-1-5-5-") {
        name = "LogonId";
    }
    if sid.starts_with("S-1-5-21-") {
        if let Some(&(_, rid_name)) = DOMAIN_RIDS.iter().find(|(rid, _)| sid.ends_with(rid)) {
            name = rid_name;
        }
    }
    name
}

/// The `[Description]` text of [`sid_type_name`]'s member.
pub fn sid_type_description(sid: &str) -> &'static str {
    let name = sid_type_name(sid);
    SID_TYPES
        .iter()
        .find(|(n, _)| *n == name)
        .map_or(name, |(_, description)| description)
}

/// The `S-1-5-21-` suffix rules of `Helpers.GetSidTypeFromSidString`
/// (`Helpers.cs:845-928`). Upstream tests them in this order and the last
/// match wins; no two suffixes can both match, so the first match is the same.
const DOMAIN_RIDS: &[(&str, &str)] = &[
    ("-498", "EnterpriseDomainControllers"),
    ("-500", "Administrator"),
    ("-501", "Guest"),
    ("-512", "DomainAdmins"),
    ("-513", "DomainUsers"),
    ("-514", "DomainGuests"),
    ("-515", "DomainComputers"),
    ("-516", "DomainDomainControllers"),
    ("-517", "CertPublishers"),
    ("-518", "SchemaAdministrators"),
    ("-519", "EnterpriseAdmins"),
    ("-520", "GroupPolicyCreatorOwners"),
    ("-521", "ReadonlyDomainControllers"),
    ("-522", "CloneableControllers"),
    ("-525", "ProtectedUsers"),
    ("-553", "RasServers"),
];

fn slice(bytes: &[u8], offset: u32, len: usize) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    bytes.get(start..start.checked_add(len)?)
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let b = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes(b.try_into().ok()?))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let b = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

/// `Helpers.SidTypeEnum` (MFT `MFT/Attributes/Helpers.cs:14-416`): each member
/// name with its `[Description]` text, in declaration order.
const SID_TYPES: &[(&str, &str)] = &[
    ("UnknownOrUserSid", "SID does not map to a common SID or this is a user SID"),
    ("Null", "S-1-0-0: No Security principal."),
    ("Everyone", "S-1-1-0: A group that includes all users."),
    ("Local", "S-1-2-0: A group that includes all users who have logged on locally."),
    ("ConsoleLogon", "S-1-2-1: A group that includes users who are logged on to the physical console. This SID can be used to implement security policies that grant different rights based on whether a user has been granted physical access to the console."),
    ("CreatorOwner", "S-1-3-0: A placeholder in an inheritable access control entry (ACE). When the ACE is inherited, the system replaces this SID with the SID for the object's creator."),
    ("CreatorGroup", "S-1-3-1: A placeholder in an inheritable ACE. When the ACE is inherited, the system replaces this SID with the SID for the primary group of the object's creator."),
    ("OwnerServer", "S-1-3-2: A placeholder in an inheritable ACE. When the ACE is inherited, the system replaces this SID with the SID for the object's owner server."),
    ("GroupServer", "S-1-3-3: A placeholder in an inheritable ACE. When the ACE is inherited, the system replaces this SID with the SID for the object's group server."),
    ("OwnerRights", "S-1-3-4: A group that represents the current owner of the object. When an ACE that carries this SID is applied to an object, the system ignores the implicit READ_CONTROL and WRITE_DAC permissions for the object owner."),
    ("NtAuthority", "S-1-5: A SID containing only the SECURITY_NT_AUTHORITY identifier authority."),
    ("Dialup", "S-1-5-1: A group that includes all users who have logged on through a dial-up connection."),
    ("Network", "S-1-5-2: A group that includes all users who have logged on through a network connection."),
    ("Batch", "S-1-5-3: A group that includes all users who have logged on through a batch queue facility."),
    ("Interactive", "S-1-5-4: A group that includes all users who have logged on interactively."),
    ("LogonId", "S-1-5-5-x-y: A logon session. The X and Y values for these SIDs are different for each logon session and are recycled when the operating system is restarted."),
    ("Service", "S-1-5-6: A group that includes all security principals that have logged on as a service."),
    ("Anonymous", "S-1-5-7: A group that represents an anonymous logon."),
    ("Proxy", "S-1-5-8: Identifies a SECURITY_NT_AUTHORITY Proxy."),
    ("EnterpriseDomainControllers", "S-1-5-9: A group that includes all domain controllers in a forest that uses an Active Directory directory service."),
    ("PrincipalSelf", "S-1-5-10: A placeholder in an inheritable ACE on an account object or group object in Active Directory. When the ACE is inherited, the system replaces this SID with the SID for the security principal that holds the account."),
    ("AuthenticatedUsers", "S-1-5-11: A group that includes all users whose identities were authenticated when they logged on."),
    ("RestrictedCode", "S-1-5-12: This SID is used to control access by untrusted code. ACL validation against tokens with RC consists of two checks, one against the token's normal list of SIDs and one against a second list (typically containing RC - the RESTRICTED_CODE token - and a subset of the original token SIDs). Access is granted only if a token passes both tests. Any ACL that specifies RC must also specify WD - the EVERYONE token. When RC is paired with WD in an ACL, a superset of EVERYONE, including untrusted code, is described."),
    ("TerminalServerUser", "S-1-5-13: A group that includes all users who have logged on to a Terminal Services server."),
    ("RemoteInteractiveLogon", "S-1-5-14: A group that includes all users who have logged on through a terminal services logon."),
    ("ThisOrganization", "S-1-5-15: A group that includes all users from the same organization."),
    ("OtherOrganization", "S-1-5-1000: A group that includes all users and computers from another organization. "),
    ("Iusr", "S-1-5-17: An account that is used by the default Internet Information Services (IIS) user."),
    ("LocalSystem", "S-1-5-18: An account that is used by the operating system."),
    ("LocalService", "S-1-5-19: A local service account."),
    ("NetworkService", "S-1-5-20: A network service account."),
    ("EnterpriseReadonlyDomainControllers", "S-1-5-21-<root domain>-498: A universal group containing all read-only domain controllers in a forest."),
    ("CompoundedAuthentication", "S-1-5-21-0-0-0-496: Device identity is included in the Kerberos service ticket. If a forest boundary was crossed, then claims transformation occurred."),
    ("ClaimsValid", "S-1-5-21-0-0-0-497: Claims were queried for in the account's domain, and if a forest boundary was crossed, then claims transformation occurred."),
    ("Administrator", "S-1-5-21-<machine>-500: A user account for the system administrator. By default, it is the only user account that is given full control over the system."),
    ("Guest", "S-1-5-21-<machine>-501: A user account for people who do not have individual accounts. This user account does not require a password. By default, the Guest account is disabled."),
    ("DomainAdmins", "S-1-5-21-<domain>-512: A global group whose members are authorized to administer the domain. By default, the DOMAIN_ADMINS group is a member of the Administrators group on all computers that have joined a domain, including the domain controllers. DOMAIN_ADMINS is the default owner of any object that is created by any member of the group."),
    ("DomainUsers", "S-1-5-21-<domain>-513: A global group that includes all user accounts in a domain."),
    ("DomainGuests", "S-1-5-21-<domain>-514: A global group that has only one member, which is the built-in Guest account of the domain."),
    ("DomainComputers", "S-1-5-21-<domain>-515: A global group that includes all clients and servers that have joined the domain."),
    ("DomainDomainControllers", "S-1-5-21-<domain>-516: A global group that includes all domain controllers in the domain."),
    ("CertPublishers", "S-1-5-21-<domain>-517: A global group that includes all computers that are running an enterprise certification authority. Cert Publishers are authorized to publish certificates for User objects in Active Directory."),
    ("SchemaAdministrators", "S-1-5-21-<root-domain>-518: A universal group in a native-mode domain, or a global group in a mixed-mode domain. The group is authorized to make schema changes in Active Directory."),
    ("EnterpriseAdmins", "S-1-5-21-<root-domain>-519: A universal group in a native-mode domain, or a global group in a mixed-mode domain. The group is authorized to make forestwide changes in Active Directory, such as adding child domains."),
    ("GroupPolicyCreatorOwners", "S-1-5-21-<domain>-520: A global group that is authorized to create new Group Policy Objects in Active Directory."),
    ("ReadonlyDomainControllers", "S-1-5-21-<domain>-521: A global group that includes all read-only domain controllers."),
    ("CloneableControllers", "S-1-5-21-<domain>-522: A global group that includes all domain controllers in the domain that may be cloned."),
    ("ProtectedUsers", "S-1-5-21-<domain>-525: A global group that are afforded additional protections against authentication security threats. For more information, see [MS-APDS] and [MS-KILE]."),
    ("RasServers", "S-1-5-21-<domain>-553: A domain local group for Remote Access Services (RAS) servers. Servers in this group have Read Account Restrictions and Read Logon Information access to User objects in the Active Directory domain local group."),
    ("BuiltinAdministrators", "S-1-5-32-544: A built-in group. After the initial installation of the operating system, the only member of the group is the Administrator account. When a computer joins a domain, the Domain Administrators group is added to the Administrators group. When a server becomes a domain controller, the Enterprise Administrators group also is added to the Administrators group."),
    ("BuiltinUsers", "S-1-5-32-545: A built-in group. After the initial installation of the operating system, the only member is the Authenticated Users group. When a computer joins a domain, the Domain Users group is added to the Users group on the computer."),
    ("BuiltinGuests", "S-1-5-32-546: A built-in group. The Guests group allows users to log on with limited privileges to a computer's built-in Guest account."),
    ("PowerUsers", "S-1-5-32-547: A built-in group. Power users can perform the following actions: Create local users and groups, Modify and delete accounts that they have created, Remove users from the Power Users, Users, and Guests groups, Install programs, Create, manage, and delete local printers, Create and delete file shares."),
    ("AccountOperators", "S-1-5-32-548: A built-in group that exists only on domain controllers. Account Operators have permission to create, modify, and delete accounts for users, groups, and computers in all containers and organizational units of Active Directory except the Built-in container and the Domain Controllers OU. Account Operators do not have permission to modify the Administrators and Domain Administrators groups, nor do they have permission to modify the accounts for members of those groups."),
    ("ServerOperators", "S-1-5-32-549: A built-in group that exists only on domain controllers. Server Operators can perform the following actions: Log on to a server interactively, Create and delete network shares, Start and stop services, Back up and restore files, Format the hard disk of a computer, Shut down the computer"),
    ("PrinterOperators", "S-1-5-32-550: A built-in group that exists only on domain controllers. Print Operators can manage printers and document queues."),
    ("BackupOperators", "S-1-5-32-551: A built-in group. Backup Operators can back up and restore all files on a computer, regardless of the permissions that protect those files."),
    ("Replicator", "S-1-5-32-552: A built-in group that is used by the File Replication Service (FRS) on domain controllers."),
    ("AliasPrew2Kcompacc", "S-1-5-32-554: A backward compatibility group that allows read access on all users and groups in the domain."),
    ("RemoteDesktop", "S-1-5-32-555: An alias. Members of this group are granted the right to log on remotely."),
    ("NetworkConfigurationOps", "S-1-5-32-556: An alias. Members of this group can have some administrative privileges to manage configuration of networking features."),
    ("IncomingForestTrustBuilders", "S-1-5-32-557: An alias. Members of this group can create incoming, one-way trusts to this forest."),
    ("PerfmonUsers", "S-1-5-32-558: An alias. Members of this group have remote access to monitor this computer."),
    ("PerflogUsers", "S-1-5-32-559: An alias. Members of this group have remote access to schedule the logging of performance counters on this computer."),
    ("WindowsAuthorizationAccessGroup", "S-1-5-32-560: An alias. Members of this group have access to the computed tokenGroupsGlobalAndUniversal attribute on User objects."),
    ("TerminalServerLicenseServers", "S-1-5-32-561: An alias. A group for Terminal Server License Servers."),
    ("DistributedComUsers", "S-1-5-32-562: An alias. A group for COM to provide computer-wide access controls that govern access to all call, activation, or launch requests on the computer."),
    ("IisIusrs", "S-1-5-32-568: A built-in group account for IIS users."),
    ("CryptographicOperators", "S-1-5-32-569: A built-in group account for cryptographic operators."),
    ("EventLogReaders", "S-1-5-32-573: A built-in local group. Members of this group can read event logs from the local machine."),
    ("CertificateServiceDcomAccess", "S-1-5-32-574: A built-in local group. Members of this group are allowed to connect to Certification Authorities in the enterprise."),
    ("RdsRemoteAccessServers", "S-1-5-32-575: A group that allows members use of Remote Application Services resources."),
    ("RdsEndpointServers", "S-1-5-32-576: A group that enables member servers to run virtual machines and host sessions."),
    ("RdsManagementServers", "S-1-5-32-577: A group that allows members to access WMI resources over management protocols (such as WS-Management via the Windows Remote Management service)."),
    ("HyperVAdmins", "S-1-5-32-578: A group that gives members access to all administrative features of Hyper-V."),
    ("AccessControlAssistanceOps", "S-1-5-32-579: A local group that allows members to remotely query authorization attributes and permissions for resources on the local computer."),
    ("RemoteManagementUsers", "S-1-5-32-580: Members of this group can access Windows Management Instrumentation (WMI) resources over management protocols (such as WS-Management [DMTF-DSP0226]). This applies only to WMI namespaces that grant access to the user."),
    ("WriteRestrictedCode", "S-1-5-33: A SID that allows objects to have an ACL that lets any service process with a write-restricted token to write to the object."),
    ("NtlmAuthentication", "S-1-5-64-10: A SID that is used when the NTLM authentication package authenticated the client."),
    ("SchannelAuthentication", "S-1-5-64-14: A SID that is used when the SChannel authentication package authenticated the client."),
    ("DigestAuthentication", "S-1-5-64-21: A SID that is used when the Digest authentication package authenticated the client."),
    ("ThisOrganizationCertificate", "S-1-5-65-1: A SID that indicates that the client's Kerberos service ticket's PAC contained a NTLM_SUPPLEMENTAL_CREDENTIAL structure (as specified in [MS-PAC] section 2.6.4)."),
    ("NtService", "S-1-5-80: An NT Service account prefix."),
    ("UserModeDrivers", "S-1-5-84-0-0-0-0-0: Identifies a user-mode driver process."),
    ("LocalAccount", "S-1-5-113: A group that includes all users who are local accounts."),
    ("LocalAccountAndMemberOfAdministratorsGroup", "S-1-5-114: A group that includes all users who are local accounts and members of the administrators group."),
    ("AllAppPackages", "S-1-15-2-1: All applications running in an app package context."),
    ("MlUntrusted", "S-1-16-0: An untrusted integrity level."),
    ("MlLow", "S-1-16-4096: A low integrity level."),
    ("MlMedium", "S-1-16-8192: A medium integrity level."),
    ("MlMediumPlus", "S-1-16-8448: A medium-plus integrity level."),
    ("MlHigh", "S-1-16-12288: A high integrity level."),
    ("MlSystem", "S-1-16-16384: A system integrity level."),
    ("MlProtectedProcess", "S-1-16-20480: A protected-process integrity level."),
    ("AuthenticationAuthorityAssertedIdentity", "S-1-18-1: A SID that means the client's identity is asserted by an authentication authority based on proof of possession of client credentials."),
    ("ServiceAssertedIdentity", "S-1-18-2: A SID that means the client's identity is asserted by a service."),
];

/// The exact-match `switch` of `Helpers.GetSidTypeFromSidString`
/// (`Helpers.cs:524-935`): SID string to `SidTypeEnum` member name.
const SID_CASES: &[(&str, &str)] = &[
    ("S-1-0-0", "Null"),
    ("S-1-1-0", "Everyone"),
    ("S-1-2-0", "Local"),
    ("S-1-2-1", "ConsoleLogon"),
    ("S-1-3-0", "CreatorOwner"),
    ("S-1-3-1", "CreatorGroup"),
    ("S-1-3-2", "OwnerServer"),
    ("S-1-3-3", "GroupServer"),
    ("S-1-3-4", "OwnerServer"),
    ("S-1-5-1", "Dialup"),
    ("S-1-5-2", "Network"),
    ("S-1-5-3", "Batch"),
    ("S-1-5-4", "Interactive"),
    ("S-1-5-6", "Service"),
    ("S-1-5-7", "Anonymous"),
    ("S-1-5-8", "Proxy"),
    ("S-1-5-9", "EnterpriseDomainControllers"),
    ("S-1-5-10", "PrincipalSelf"),
    ("S-1-5-11", "AuthenticatedUsers"),
    ("S-1-5-12", "RestrictedCode"),
    ("S-1-5-13", "TerminalServerUser"),
    ("S-1-5-14", "RemoteInteractiveLogon"),
    ("S-1-5-15", "ThisOrganization"),
    ("S-1-5-17", "Iusr"),
    ("S-1-5-18", "LocalSystem"),
    ("S-1-5-19", "LocalService"),
    ("S-1-5-20", "NetworkService"),
    ("S-1-5-21-0-0-0-496", "CompoundedAuthentication"),
    ("S-1-5-21-0-0-0-497", "ClaimsValid"),
    ("S-1-5-32-544", "BuiltinAdministrators"),
    ("S-1-5-32-545", "BuiltinUsers"),
    ("S-1-5-32-546", "BuiltinGuests"),
    ("S-1-5-32-547", "PowerUsers"),
    ("S-1-5-32-548", "AccountOperators"),
    ("S-1-5-32-549", "ServerOperators"),
    ("S-1-5-32-550", "PrinterOperators"),
    ("S-1-5-32-551", "BackupOperators"),
    ("S-1-5-32-552", "Replicator"),
    ("S-1-5-32-554", "AliasPrew2Kcompacc"),
    ("S-1-5-32-555", "RemoteDesktop"),
    ("S-1-5-32-556", "NetworkConfigurationOps"),
    ("S-1-5-32-557", "IncomingForestTrustBuilders"),
    ("S-1-5-32-558", "PerfmonUsers"),
    ("S-1-5-32-559", "PerflogUsers"),
    ("S-1-5-32-560", "WindowsAuthorizationAccessGroup"),
    ("S-1-5-32-561", "TerminalServerLicenseServers"),
    ("S-1-5-32-562", "DistributedComUsers"),
    ("S-1-5-32-568", "IisIusrs"),
    ("S-1-5-32-569", "CryptographicOperators"),
    ("S-1-5-32-573", "EventLogReaders"),
    ("S-1-5-32-574", "CertificateServiceDcomAccess"),
    ("S-1-5-32-575", "RdsRemoteAccessServers"),
    ("S-1-5-32-576", "RdsEndpointServers"),
    ("S-1-5-32-577", "RdsManagementServers"),
    ("S-1-5-32-578", "HyperVAdmins"),
    ("S-1-5-32-579", "AccessControlAssistanceOps"),
    ("S-1-5-32-580", "RemoteManagementUsers"),
    ("S-1-5-33", "WriteRestrictedCode"),
    ("S-1-5-64-10", "NtlmAuthentication"),
    ("S-1-5-64-14", "SchannelAuthentication"),
    ("S-1-5-64-21", "DigestAuthentication"),
    ("S-1-5-65-1", "ThisOrganizationCertificate"),
    ("S-1-5-80", "NtService"),
    ("S-1-5-84-0-0-0-0-0", "UserModeDrivers"),
    ("S-1-5-113", "LocalAccount"),
    ("S-1-5-114", "LocalAccountAndMemberOfAdministratorsGroup"),
    ("S-1-5-1000", "OtherOrganization"),
    ("S-1-15-2-1", "AllAppPackages"),
    ("S-1-16-0", "MlUntrusted"),
    ("S-1-16-4096", "MlLow"),
    ("S-1-16-8192", "MlMedium"),
    ("S-1-16-8448", "MlMediumPlus"),
    ("S-1-16-12288", "MlHigh"),
    ("S-1-16-16384", "MlSystem"),
    ("S-1-16-20480", "MlProtectedProcess"),
    ("S-1-18-1", "AuthenticationAuthorityAssertedIdentity"),
    ("S-1-18-2", "ServiceAssertedIdentity"),
];

/// `DumpAcl` of MFTECmd's `--de` (`Program.cs:2620-2652`): the ACL header,
/// then each ACE with its size, type, flags, mask, SID and SID type.
pub fn de_acl_lines(acl: &Acl) -> Vec<String> {
    let mut lines = vec![
        format!("    ACL Revision:   0x{:X}", acl.revision()),
        format!("    ACL Size:       0x{:X}", acl.size()),
        format!("    ACL Type:       {}", acl.kind),
        format!("    Sbz1:           0x{:X}", acl.sbz1()),
        format!("    Sbz2:           0x{:X}", acl.sbz2()),
        String::new(),
        format!("    ACE Records Count: {}", acl.ace_count()),
        String::new(),
    ];
    for (i, ace) in acl.aces().iter().enumerate() {
        let sid = ace.sid();
        lines.extend([
            format!("    ------------ Ace record #{i} ------------"),
            format!("    ACE Size:  0x{:X}", ace.size()),
            format!("    ACE Type:  {}", ace.ace_type()),
            format!("    ACE Flags: {}", ace_flags(ace, ", ")),
            format!("    Mask:      {}", ace_mask(ace, ", ")),
            format!("    SID:       {sid}"),
            format!("    SID Type:  {}", sid_type_name(&sid)),
            format!("    SID Type Description: {}", sid_type_description(&sid)),
            String::new(),
        ]);
    }
    lines
}

/// `AceFlagsEnum.ToString()`, members joined by `separator`.
fn ace_flags(ace: &Ace, separator: &str) -> String {
    flags_to_string(u32::from(ace.flags()), ACE_FLAGS, Some("None"), true).replace('|', separator)
}

/// `MasksEnum.ToString()`, members joined by `separator`.
fn ace_mask(ace: &Ace, separator: &str) -> String {
    flags_to_string(ace.mask(), ACE_MASKS, None, true).replace('|', separator)
}

/// `ControlEnum.ToString()`, members joined by `separator`.
pub fn control_text(control: u16, separator: &str) -> String {
    flags_to_string(u32::from(control), SD_CONTROL, None, false).replace('|', separator)
}

/// How `--ds` prints a SID: the description of a well-known one (which
/// starts with the SID), else the SID.
fn ds_sid(sid: &str) -> String {
    if sid_type_name(sid) == "UnknownOrUserSid" {
        sid.to_string()
    } else {
        sid_type_description(sid).to_string()
    }
}

/// `{n:N0}` in the en-US culture of the reference run: digits grouped by
/// three with `,`.
fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The static `DumpAcl` of `--ds` (`Program.cs:1778`).
fn ds_acl_lines(acl: &Acl) -> Vec<String> {
    let aces = acl.aces();
    let mut lines = vec![
        format!("ACE record count: {}", grouped(aces.len())),
        format!("ACL type: {}", acl.kind),
        String::new(),
    ];
    for (i, ace) in aces.iter().enumerate() {
        lines.extend([
            format!("------------ Ace record #{i} ------------"),
            format!("Type: {}", ace.ace_type()),
            format!("Flags: {}", ace_flags(ace, " | ")),
            format!("Mask: {}", ace_mask(ace, " | ")),
            format!("SID: {}", ds_sid(&ace.sid())),
            String::new(),
        ]);
    }
    lines
}

/// MFTECmd's `--ds` text for one `$SDS` entry (`Program.cs:1714-1806`),
/// from `Details for security record` on. `source` is the `$SDS` path as
/// given.
pub fn ds_lines(entry: &SdsEntry, source: &str) -> Vec<String> {
    let d = &entry.descriptor;
    let mut lines = vec![
        format!(
            "Details for security record # {} (0x{:X}), Found in {source}",
            entry.id, entry.id
        ),
        format!(
            "Hash value: {}, Offset: 0x{:X}",
            entry.hash_text(),
            entry.offset
        ),
        format!("Control flags: {}", control_text(d.control(), " | ")),
        String::new(),
        format!("Owner SID: {}", ds_sid(&d.owner_sid())),
        format!("Group SID: {}", ds_sid(&d.group_sid())),
    ];
    if let Some(dacl) = d.dacl() {
        lines.push(String::new());
        lines.push("Discretionary Access Control List".to_string());
        lines.extend(ds_acl_lines(&dacl));
    }
    if let Some(sacl) = d.sacl() {
        lines.push(String::new());
        lines.push("System Access Control List".to_string());
        lines.extend(ds_acl_lines(&sacl));
    }
    lines
}

#[cfg(test)]
pub(crate) mod testutil {
    /// A SID: revision 1, the 48-bit authority, then the subauthorities.
    pub fn sid(authority: u8, subs: &[u32]) -> Vec<u8> {
        let mut s = vec![1, subs.len() as u8, 0, 0, 0, 0, 0, authority];
        for sub in subs {
            s.extend_from_slice(&sub.to_le_bytes());
        }
        s
    }

    /// An ACE of `ace_type` with `body` after the header and mask, its size
    /// field set to the whole length.
    pub fn ace(ace_type: u8, body: &[u8]) -> Vec<u8> {
        let size = (8 + body.len()) as u16;
        let mut a = vec![ace_type, 0];
        a.extend_from_slice(&size.to_le_bytes());
        a.extend_from_slice(&0x0012_0089_u32.to_le_bytes());
        a.extend_from_slice(body);
        a
    }

    /// An ACL holding `aces`.
    pub fn acl(aces: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = aces.concat();
        let size = (8 + body.len()) as u16;
        let mut a = vec![2, 0];
        a.extend_from_slice(&size.to_le_bytes());
        a.extend_from_slice(&(aces.len() as u16).to_le_bytes());
        a.extend_from_slice(&[0, 0]);
        a.extend_from_slice(&body);
        a
    }

    /// A self-relative descriptor: SYSTEM owner, Administrators group, and a
    /// DACL with one AccessAllowed ACE for SYSTEM (control
    /// `SeDaclPresent|SeSelfRelative`). 0x4C bytes.
    pub fn descriptor() -> Vec<u8> {
        let owner = sid(5, &[18]);
        let group = sid(5, &[32, 544]);
        let mut system = Vec::new();
        system.extend_from_slice(&owner);
        let dacl = acl(&[ace(0, &system)]);
        let owner_at = 0x14u32;
        let group_at = owner_at + owner.len() as u32;
        let dacl_at = group_at + group.len() as u32;
        let mut d = vec![1, 0];
        d.extend_from_slice(&0x8004_u16.to_le_bytes());
        d.extend_from_slice(&owner_at.to_le_bytes());
        d.extend_from_slice(&group_at.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&dacl_at.to_le_bytes());
        d.extend_from_slice(&owner);
        d.extend_from_slice(&group);
        d.extend_from_slice(&dacl);
        d
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    fn entry(descriptor: Vec<u8>) -> SdsEntry {
        SdsEntry {
            hash: 0x32FE_C6CB,
            id: 256,
            offset: 0,
            size: 0x14 + descriptor.len() as u32,
            file_offset: 0,
            from_mirror: false,
            descriptor: SecurityDescriptor::parse(&descriptor).unwrap(),
        }
    }

    #[test]
    fn ds_lines_match_mftecmd_layout() {
        let system_desc = "S-1-5-18: An account that is used by the operating system.";
        let lines = ds_lines(&entry(descriptor()), "/x/$SDS");
        assert_eq!(
            lines[0],
            "Details for security record # 256 (0x100), Found in /x/$SDS"
        );
        assert_eq!(lines[1], "Hash value: CBC6FE32, Offset: 0x0");
        assert_eq!(lines[2], "Control flags: SeDaclPresent | SeSelfRelative");
        assert_eq!(lines[3], "");
        assert_eq!(lines[4], format!("Owner SID: {system_desc}"));
        assert!(lines[5].starts_with("Group SID: S-1-5-32-544: A built-in group."));
        assert_eq!(
            &lines[6..],
            [
                "",
                "Discretionary Access Control List",
                "ACE record count: 1",
                "ACL type: Discretionary",
                "",
                "------------ Ace record #0 ------------",
                "Type: AccessAllowed",
                "Flags: None",
                "Mask: FileReadDirList | ReadEa | ReadAttrs | ReadControl | Synchronize",
                &format!("SID: {system_desc}"),
                "",
            ]
        );
    }

    #[test]
    fn ds_user_sids_print_as_sids() {
        let mut d = descriptor();
        // Owner S-1-5-21-1-2-3-1001: a user SID, printed as is.
        let user = sid(5, &[21, 1, 2, 3, 1001]);
        d.truncate(0x14);
        let owner_at = 0x14u32;
        d[4..8].copy_from_slice(&owner_at.to_le_bytes());
        d[8..12].copy_from_slice(&owner_at.to_le_bytes());
        d[2..4].copy_from_slice(&0x8000u16.to_le_bytes());
        d.extend_from_slice(&user);
        let lines = ds_lines(&entry(d), "s");
        assert_eq!(lines[2], "Control flags: SeSelfRelative");
        assert_eq!(lines[4], "Owner SID: S-1-5-21-1-2-3-1001");
        assert_eq!(lines[5], "Group SID: S-1-5-21-1-2-3-1001");
        assert_eq!(lines.len(), 6);
    }

    #[test]
    fn de_acl_lines_shape() {
        let d = SecurityDescriptor::parse(&descriptor()).unwrap();
        assert_eq!(
            de_acl_lines(&d.dacl().unwrap()),
            [
                "    ACL Revision:   0x2",
                "    ACL Size:       0x1C",
                "    ACL Type:       Discretionary",
                "    Sbz1:           0x0",
                "    Sbz2:           0x0",
                "",
                "    ACE Records Count: 1",
                "",
                "    ------------ Ace record #0 ------------",
                "    ACE Size:  0x14",
                "    ACE Type:  AccessAllowed",
                "    ACE Flags: None",
                "    Mask:      FileReadDirList, ReadEa, ReadAttrs, ReadControl, Synchronize",
                "    SID:       S-1-5-18",
                "    SID Type:  LocalSystem",
                "    SID Type Description: S-1-5-18: An account that is used by the operating system.",
                "",
            ]
        );
    }

    #[test]
    fn sid_conversion_uses_subauthority_count() {
        assert_eq!(
            sid_to_string(&[1, 1, 0, 0, 0, 0, 0, 5, 0x12, 0, 0, 0]),
            "S-1-5-18"
        );
        assert_eq!(
            sid_to_string(&[1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 2, 0, 0, 0xFF, 0xFF]),
            "S-1-5-32-544"
        );
        // The count says 5, the bytes hold 1.
        assert_eq!(
            sid_to_string(&[1, 5, 0, 0, 0, 0, 0, 5, 0x15, 0, 0, 0]),
            "S-1-5-21"
        );
        assert_eq!(sid_to_string(&[1, 1, 0]), "");
    }

    #[test]
    fn ace_sid_ignores_callback_application_data() {
        let mut body = sid(5, &[32, 545]);
        body.extend_from_slice(b"artxappdata12345");
        let ace = Ace { raw: ace(9, &body) };
        assert_eq!(ace.ace_type(), "AccessAllowedCallback");
        assert_eq!(ace.sid(), "S-1-5-32-545");
    }

    #[test]
    fn object_ace_sid_skips_both_guids() {
        let mut body = 3u32.to_le_bytes().to_vec();
        body.extend_from_slice(&[0xAB; 32]);
        body.extend_from_slice(&sid(5, &[18]));
        let ace = Ace { raw: ace(5, &body) };
        assert_eq!(ace.ace_type(), "AccessAllowedObject");
        assert_eq!(ace.sid(), "S-1-5-18");
    }

    #[test]
    fn large_ace_does_not_throw_off_the_rest() {
        let mut big = sid(5, &[18]);
        big.resize(0x110 - 8, 0x41);
        let small = sid(1, &[0]);
        let raw = acl(&[ace(0, &big), ace(0, &small)]);
        let acl = Acl {
            raw,
            kind: AclKind::Discretionary,
        };
        let sizes: Vec<u16> = acl.aces().iter().map(Ace::size).collect();
        assert_eq!(sizes, [0x110, 0x14]);
        let sids: Vec<String> = acl.aces().iter().map(Ace::sid).collect();
        assert_eq!(sids, ["S-1-5-18", "S-1-1-0"]);
    }

    #[test]
    fn acl_shorter_than_six_bytes_has_zero_aces() {
        let acl = Acl {
            raw: vec![2, 0, 8, 0, 1],
            kind: AclKind::Security,
        };
        assert_eq!(acl.ace_count(), 0);
        assert!(acl.aces().is_empty());
        assert_eq!(acl.kind.to_string(), "Security");
    }

    #[test]
    fn descriptor_shorter_than_0x14_is_not_parsed() {
        assert!(SecurityDescriptor::parse(&[0; 0x13]).is_none());
        assert!(SecurityDescriptor::parse(&[0; 0x14]).is_some());
    }

    #[test]
    fn descriptor_reads_owner_group_and_dacl() {
        let d = SecurityDescriptor::parse(&descriptor()).unwrap();
        assert_eq!(d.revision(), 1);
        assert_eq!(d.control(), 0x8004);
        assert_eq!(d.owner_sid(), "S-1-5-18");
        assert_eq!(d.group_sid(), "S-1-5-32-544");
        assert!(d.sacl().is_none());
        let dacl = d.dacl().unwrap();
        assert_eq!(dacl.kind.to_string(), "Discretionary");
        assert_eq!(dacl.ace_count(), 1);
        let aces = dacl.aces();
        assert_eq!(aces.len(), 1);
        assert_eq!(aces[0].ace_type(), "AccessAllowed");
        assert_eq!(aces[0].mask(), 0x0012_0089);
        assert_eq!(aces[0].sid(), "S-1-5-18");
    }

    /// An owner offset past the end, or a DACL offset of 0, is absent, not
    /// out of range.
    #[test]
    fn descriptor_offsets_out_of_range_are_absent() {
        let mut raw = descriptor();
        raw[4..8].copy_from_slice(&0xFFFF_FFF0_u32.to_le_bytes());
        raw[0x10..0x14].copy_from_slice(&0u32.to_le_bytes());
        let d = SecurityDescriptor::parse(&raw).unwrap();
        assert_eq!(d.owner_sid(), "");
        assert!(d.dacl().is_none());
    }

    #[test]
    fn sid_types_follow_helpers() {
        assert_eq!(sid_type_name("S-1-5-18"), "LocalSystem");
        assert_eq!(
            sid_type_description("S-1-5-18"),
            "S-1-5-18: An account that is used by the operating system."
        );
        assert_eq!(sid_type_name("S-1-3-4"), "OwnerServer");
        assert_eq!(sid_type_name("S-1-5-5-0-1234"), "LogonId");
        assert_eq!(sid_type_name("S-1-5-21-1-2-3-500"), "Administrator");
        assert_eq!(sid_type_name("S-1-5-21-1-2-3-1001"), "UnknownOrUserSid");
        assert_eq!(
            sid_type_description("S-1-5-21-1-2-3-1001"),
            "SID does not map to a common SID or this is a user SID"
        );
        assert_eq!(sid_type_name(""), "UnknownOrUserSid");
    }
}
