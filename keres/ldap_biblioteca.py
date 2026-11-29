"""CRTO LDAP search cheatsheet (Greg Durys) as data, to prefill the custom LDAP query.

Picking one fills the filter and attributes VERBATIM: the cheatsheet placeholders (DC=MEGACORP,DC=COM, names like
WEB-1, example SIDs) stay visible and are edited by hand. `base` is only set when the cheatsheet used a base other
than the domain's; empty means "the domain base" (resolved by `ldap.buscar` from the rootDSE). `scope` is the LDAP
scope (2 = subtree).

Nothing runs: it is an editable template. Many queries use substrings (`*SQL*`) and matching rules (the bitwise
`1.2.840.113556.1.4.803`, the transitive `1.2.840.113556.1.4.1941`), which the `ldap.py` filter parser supports.
Titles and notes are in English on purpose (they mirror the cheatsheet).

Source: https://gist.github.com/GregDurys/cb3b1b5baa1589f0bec50290e10f93ab
"""

# Each entry: section, title, filter, attributes (list; empty = all), scope (0/1/2), base ("" = domain base),
# note (optional). Order is the portal order.
_BIBLIOTECA = [
    # -- Users ----------------------------------------------------------------------------------------------
    ("Users", "All users",
     "(samAccountType=805306368)", [], 2, "", ""),
    ("Users", "All users (minimal attributes for BloodHound)",
     "(samAccountType=805306368)",
     ["samaccounttype", "distinguishedname", "objectsid", "serviceprincipalname", "useraccountcontrol",
      "ntsecuritydescriptor"], 2, "", ""),
    ("Users", "Admin-protected accounts (adminCount=1)",
     "(&(samAccountType=805306368)(adminCount=1))", ["name", "memberof"], 2, "", ""),
    ("Users", "Admin-protected, excluding krbtgt",
     "(&(samAccountType=805306368)(adminCount=1)(!(name=krbtgt)))", [], 2, "", ""),
    ("Users", "With \"admin\" in description or name",
     "(&(samAccountType=805306368)(|(description=*admin*)(samaccountname=*adm*)))", [], 2, "", ""),
    ("Users", "A user by samAccountName",
     "(samAccountName=USERNAME)", ["userAccountControl", "memberOf"], 2, "",
     "Replace USERNAME with the samAccountName."),
    ("Users", "A user by SID",
     "(objectsid=S-1-5-21-DOMAIN_SID-1108)", ["*", "ntsecuritydescriptor"], 2, "",
     "Use the real SID."),
    ("Users", "AS-REP roastable (no pre-auth)",
     "(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))",
     ["samaccountname"], 2, "", ""),
    ("Users", "With SPNs (kerberoastable)",
     "(&(samAccountType=805306368)(servicePrincipalName=*))",
     ["samaccountname", "serviceprincipalname"], 2, "", ""),
    ("Users", "MSSQL service accounts",
     "(&(samAccountType=805306368)(servicePrincipalName=MSSQLSvc*))",
     ["name", "samAccountName", "servicePrincipalName"], 2, "", ""),
    ("Users", "Domain Admins members",
     "(&(samAccountType=805306368)(memberOf=CN=Domain Admins,CN=Users,DC=MEGACORP,DC=COM))",
     ["samAccountName", "userAccountControl"], 2, "",
     "Adjust the group DN to your domain."),

    # -- Computers ------------------------------------------------------------------------------------------
    ("Computers", "All computers",
     "(samAccountType=805306369)", ["samAccountName", "dNSHostName"], 2, "", ""),
    ("Computers", "Unconstrained delegation (computers)",
     "(&(samAccountType=805306369)(userAccountControl:1.2.840.113556.1.4.803:=524288))",
     ["samaccountname"], 2, "", ""),
    ("Computers", "Constrained delegation (computers)",
     "(&(samAccountType=805306369)(msDS-AllowedToDelegateTo=*))",
     ["samAccountName", "msDS-AllowedToDelegateTo", "userAccountControl"], 2, "", ""),
    ("Computers", "Constrained delegation (users/service)",
     "(&(samAccountType=805306368)(msDS-AllowedToDelegateTo=*))",
     ["samAccountName", "msDS-AllowedToDelegateTo", "userAccountControl"], 2, "", ""),
    ("Computers", "Protocol transition (S4U2Self)",
     "(&(samAccountType=805306369)(userAccountControl:1.2.840.113556.1.4.803:=16777216))",
     ["samAccountName", "msDS-AllowedToDelegateTo"], 2, "", ""),
    ("Computers", "RBCD configured",
     "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)",
     ["samAccountName", "msDS-AllowedToActOnBehalfOfOtherIdentity"], 2, "", ""),
    ("Computers", "UAC flags for a specific computer",
     "(&(samAccountType=805306369)(samaccountname=WEB-1$))", ["userAccountControl"], 2, "",
     "Replace WEB-1$ with the computer."),

    # -- Groups ---------------------------------------------------------------------------------------------
    ("Groups", "All groups",
     "(samAccountType=268435456)", [], 2, "", ""),
    ("Groups", "A group by cn (SID and members)",
     "(cn=SQL Admins)", ["objectSid", "member"], 2, "", "Change the cn."),
    ("Groups", "SQL/DB-related groups",
     "(&(samAccountType=268435456)(|(name=*SQL*)(name=*DB*)(name=*Database*)))",
     ["distinguishedName", "member"], 2, "", ""),
    ("Groups", "Direct group membership (memberOf)",
     "(memberOf=CN=Cross Domain Access,CN=Users,DC=MEGACORP,DC=COM)", ["samAccountName"], 2, "",
     "Adjust the group DN."),
    ("Groups", "Transitive membership of Domain Admins",
     "(memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins,CN=Users,DC=MEGACORP,DC=COM)",
     ["samaccountname"], 2, "", "Adjust the group DN. Includes nested membership."),
    ("Groups", "Trust accounts",
     "(samAccountType=805306370)", ["samAccountName"], 2, "", ""),
    ("Groups", "Resolve a SID",
     "(objectSid=S-1-5-21-DOMAIN_SID-3103)", ["samAccountName", "objectClass", "member"], 2, "",
     "Use the real SID."),

    # -- Domain, OUs and GPOs -------------------------------------------------------------------------------
    ("Domain and GPOs", "Domain object (domain SID)",
     "(objectClass=domain)", ["name", "objectSid"], 2, "", ""),
    ("Domain and GPOs", "All GPOs (name and SYSVOL path)",
     "(objectClass=groupPolicyContainer)", ["displayName", "gPCFileSysPath"], 2, "", ""),
    ("Domain and GPOs", "GPOs with a WMI filter",
     "(objectClass=groupPolicyContainer)", ["displayName", "gPCWQLFilter"], 2, "", ""),
    ("Domain and GPOs", "GPO by name",
     "(displayName=*SQL*)", ["displayName", "gPCFileSysPath"], 2,
     "CN=Policies,CN=System,DC=MEGACORP,DC=COM", "Adjust the base to your domain."),
    ("Domain and GPOs", "Where a GPO is linked",
     "(&(|(objectClass=organizationalUnit)(objectClass=domain))(gPLink=*ABCD1234*))",
     ["objectClass", "name"], 2, "", "Replace ABCD1234 with the GPO GUID."),
    ("Domain and GPOs", "gPLink of an OU",
     "(&(objectClass=organizationalUnit)(name=Servers))", ["gPLink"], 2, "", "Change the OU name."),

    # -- Trusts ---------------------------------------------------------------------------------------------
    ("Trusts", "All trusts",
     "(objectClass=trustedDomain)",
     ["name", "trustDirection", "trustAttributes", "trustPartner", "flatName"], 2, "", ""),
    ("Trusts", "Trust NetBIOS name to objectGUID",
     "(flatName=FOREIGN)", ["objectGUID"], 2, "", "Replace FOREIGN with the NetBIOS name."),

    # -- ADCS (from certipy - NOT OPSEC-SAFE) ---------------------------------------------------------------
    # !!! These queries replicate `certipy find`'s LDAP enumeration (ly4k/Certipy,
    # certipy/commands/find.py). They are NOT opsec-safe: pulling the full
    # attribute set + nTSecurityDescriptor DACL over the whole Certificate
    # Templates / OID containers is a well-known, heavily-signatured ADCS
    # enumeration pattern (Defender for Identity, ADCS 4662 SACL auditing, etc.).
    # Use only where detection is acceptable; prefer offline registry parsing
    # (certipy parse) for stealth. The DACL needs the SD-flags control
    # (LDAP_SERVER_SD_FLAGS_OID 1.2.840.113556.1.4.801) - ldap.py already sends
    # it (SD_FLAGS = 0x07). The thin set used before (name + 3 flags + SD) is NOT
    # enough for ESC detection: without schema version, RA-signature and
    # application policies the EKUs are mis-derived and ESC1/2/3 can't be computed.
    ("ADCS", "Certificate Templates (certipy - NOT opsec-safe)",
     "(objectClass=pKICertificateTemplate)",
     ["cn", "name", "displayName", "pKIExpirationPeriod", "pKIOverlapPeriod",
      "msPKI-Enrollment-Flag", "msPKI-Private-Key-Flag", "msPKI-Certificate-Name-Flag",
      "msPKI-Certificate-Policy", "msPKI-Minimal-Key-Size", "msPKI-RA-Signature",
      "msPKI-Template-Schema-Version", "msPKI-RA-Application-Policies",
      "msPKI-Certificate-Application-Policy",
      "pKIExtendedKeyUsage", "nTSecurityDescriptor", "objectGUID",
      "whenCreated", "whenChanged"], 2,
     "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=MEGACORP,DC=COM",
     "From certipy find - NOT OPSEC-SAFE (noisy, signatured). Adjust the base. Full attribute set required for ESC detection."),
    ("ADCS", "Certificate Authorities / Enrollment Services (certipy - NOT opsec-safe)",
     "(objectClass=pKIEnrollmentService)",
     ["cn", "name", "dNSHostName", "cACertificateDN", "cACertificate",
      "certificateTemplates", "objectGUID"], 2,
     "CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=MEGACORP,DC=COM",
     "From certipy find - NOT OPSEC-SAFE. Adjust the base. certificateTemplates links each CA to the templates it publishes."),
    ("ADCS", "Issuance Policies / OIDs - ESC13 (certipy - NOT opsec-safe)",
     "(objectClass=msPKI-Enterprise-Oid)",
     ["cn", "name", "displayName", "msDS-OIDToGroupLink", "msPKI-Cert-Template-OID",
      "nTSecurityDescriptor", "objectGUID"], 2,
     "CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=MEGACORP,DC=COM",
     "From certipy find - NOT OPSEC-SAFE. Adjust the base. msDS-OIDToGroupLink is the ESC13 OID-to-group link."),
    ("ADCS", "Certification Authorities / Root CA (certipy-style - NOT opsec-safe)",
     "(objectClass=certificationAuthority)",
     ["cn", "name", "cACertificate", "nTSecurityDescriptor", "objectGUID"], 2,
     "CN=Certification Authorities,CN=Public Key Services,CN=Services,CN=Configuration,DC=MEGACORP,DC=COM",
     "NOT OPSEC-SAFE. Adjust the base. Root CA trust chain - collected by BloodHound CE (not by certipy find itself)."),
    ("ADCS", "NTAuth store / NTAuthCertificates (certipy-style - NOT opsec-safe)",
     "(objectClass=certificationAuthority)",
     ["cn", "name", "cACertificate", "nTSecurityDescriptor", "objectGUID"], 0,
     "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=MEGACORP,DC=COM",
     "NOT OPSEC-SAFE. Adjust the base (base scope). CAs trusted for AD auth - needed to compute ESC1."),

    # -- Foreign Security Principals ------------------------------------------------------------------------
    ("Foreign Security Principals", "Foreign Security Principals",
     "(objectClass=foreignSecurityPrincipal)", ["objectSid", "memberOf"], 2, "", ""),

    # -- BOFHound bulk collection ---------------------------------------------------------------------------
    ("BOFHound bulk", "Domains, OUs and GPOs",
     "(|(objectClass=domain)(objectClass=organizationalUnit)(objectClass=groupPolicyContainer))",
     ["*", "ntsecuritydescriptor"], 2, "", ""),
    ("BOFHound bulk", "Users, computers and groups",
     "(|(samAccountType=805306368)(samAccountType=805306369)(samAccountType=268435456))",
     ["*", "ntsecuritydescriptor"], 2, "", ""),
]

_CAMPOS = ("seccion", "titulo", "filtro", "atributos", "scope", "base", "nota")


def biblioteca() -> list[dict]:
    """The queries as a list of dicts, in portal order."""
    return [dict(zip(_CAMPOS, fila)) for fila in _BIBLIOTECA]
