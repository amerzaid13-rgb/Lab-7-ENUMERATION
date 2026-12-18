# IKB21403 Vulnerability Analysis — Chapter 5: Enumeration Report

> **Course:** IKB21403 Vulnerability Analysis
>
> **Lab:** Chapter 5 — Enumeration (Challenges 1–13)
>
> **Target (Victim):** Metasploitable 2 — `192.168.108.131` (`MAC: 00:0C:29:1D:BC:23`)
>
> **Attacker Hosts:** Windows VM (`192.168.108.128/24`, `Ethernet0`) & Linux/Kali VM (`zed@zed`)

## Table of Contents

 1. [Challenge 1: NetBIOS Enumeration](#challenge-1-netbios-enumeration)

 2. [Challenge 2: Fast Nmap Scan](#challenge-2-fast-nmap-scan)

 3. [Challenge 3: DNS Records](#challenge-3-dns-records)

 4. [Challenge 4: SNMPwalk](#challenge-4-snmpwalk)

 5. [Challenge 5: TTL OS Fingerprinting](#challenge-5-ttl-os-fingerprinting)

 6. [Challenge 6: Anonymous LDAP Query](#challenge-6-anonymous-ldap-query)

 7. [Challenge 7: SMTP VRFY / EXPN](#challenge-7-smtp-vrfy--expn)

 8. [Challenge 8: NTP Enumeration](#challenge-8-ntp-enumeration)

 9. [Challenge 9: FTP Banner](#challenge-9-ftp-banner)

10. [Challenge 10: Anonymous FTP Login](#challenge-10-anonymous-ftp-login)

11. [Challenge 11: SMB NSE Enumeration](#challenge-11-smb-nse-enumeration)

12. [Challenge 12: Enum4linux](#challenge-12-enum4linux)

13. [Challenge 13: NFS Exports](#challenge-13-nfs-exports)

## Challenge 1: NetBIOS Enumeration

### Objective

Enumerate NetBIOS names, workgroup/domain membership, and SMB/file-sharing service indicators on the target host using `nbtstat` (`UDP/137`).

### Lab Environment

* **Attacker VM (Windows):** `192.168.108.128/24` (`Ethernet0`)

* **Target VM (Metasploitable 2 — Linux):** `192.168.108.131/24` (`eth0`)

* **Secondary Tested Host:** `192.168.108.129` (reachable via ICMP, `TTL=64`; NetBIOS/SMB ports `137`, `139`, `445` filtered/closed)

### Commands Executed

```cmd
:: Layer 3 reachability check
ping 192.168.108.131

:: NetBIOS Remote Machine Name Table query (uppercase -A for IP address)
nbtstat -A 192.168.108.131
```

### Findings

* **ICMP Reachability:** 4/4 replies received (`time<1ms`, `TTL=64`).

* **NetBIOS Remote Machine Name Table:**

  | Name | Code | Type | Status |
  | :--- | :--- | :--- | :--- |
  | `METASPLOITABLE` | `<00>` | UNIQUE | Registered |
  | `METASPLOITABLE` | `<03>` | UNIQUE | Registered |
  | `METASPLOITABLE` | `<20>` | UNIQUE | Registered |
  | `..__MSBROWSE__..` | `<01>` | GROUP | Registered |
  | `WORKGROUP` | `<00>` | GROUP | Registered |
  | `WORKGROUP` | `<1D>` | UNIQUE | Registered |
  | `WORKGROUP` | `<1E>` | GROUP | Registered |

* **Target Network Interface (`ifconfig eth0`):** `192.168.108.131`, Netmask `255.255.255.0`, MAC `00:0c:29:1d:bc:23`.

### Evidence

* ![Challenge 1.1 — Ping Reachability](Picture%20Folder/ch%201.1.png)
* ![Challenge 1.2 — NetBIOS Remote Machine Name Table](Picture%20Folder/ch1.2.png)
* ![Challenge 1.3 — Metasploitable eth0 Configuration](Picture%20Folder/ch1.3.png)

## Challenge 2: Fast Nmap Scan

### Objective

Perform a fast TCP port scan of the top 100 common ports on Metasploitable 2 to identify exposed services for follow-up enumeration.

### Lab Environment

* **Attacker:** Windows (`192.168.108.128/24`, Command Prompt, Nmap 7.993)

* **Target:** Metasploitable 2 (`192.168.108.131/24`, `eth0`)

### Command Executed

```cmd
nmap -F 192.168.108.131
```

### Findings

* Host is up (`0.00098s` latency); **82 closed TCP ports** (reset), **18 open TCP ports**:

  | Port | State | Service |
  | :--- | :--- | :--- |
  | `21/tcp` | open | `ftp` |
  | `22/tcp` | open | `ssh` |
  | `23/tcp` | open | `telnet` |
  | `25/tcp` | open | `smtp` |
  | `53/tcp` | open | `domain` |
  | `80/tcp` | open | `http` |
  | `111/tcp` | open | `rpcbind` |
  | `139/tcp` | open | `netbios-ssn` |
  | `445/tcp` | open | `microsoft-ds` |
  | `513/tcp` | open | `login` |
  | `514/tcp` | open | `shell` |
  | `2049/tcp` | open | `nfs` |
  | `2121/tcp` | open | `ccproxy-ftp` |
  | `3306/tcp` | open | `mysql` |
  | `5432/tcp` | open | `postgresql` |
  | `5900/tcp` | open | `vnc` |
  | `6000/tcp` | open | `X11` |
  | `8009/tcp` | open | `ajp13` |

* **MAC Address:** `00:0C:29:1D:BC:23` (VMware)

### Evidence

* ![Challenge 2.1 — Fast Nmap Scan Output](Picture%20Folder/ch2.1.png)

## Challenge 3: DNS Records

### Objective

Query public DNS records (`A`, `AAAA`, `MX`, and `NS`) for `example.com` from Windows Command Prompt to identify IPv4/IPv6 addressing, mail routing, and authoritative name servers.

### Lab Environment

* **Attacker VM (Windows):** `192.168.108.128/24` (Command Prompt)

* **Target Domain:** `example.com` (RFC 2606 reserved example domain)

* **DNS Server Used:** `192.168.108.2`

### Commands Executed

```cmd
nslookup example.com
nslookup -type=AAAA example.com
nslookup -type=MX example.com
nslookup -type=NS example.com
```

### Findings

* **A Record (IPv4):** `172.66.147.243` (returned as `example.com.localdomain`)

* **AAAA Records (IPv6):** `2606:4700:10::ac42:93f3`, `2606:4700:10::6814:179a`

* **MX Record (Mail Server):** `MX preference = 0, mail exchanger = (root)` (null/no-mail indicator)

* **NS Records (Authoritative Name Servers):**

  * `elliott.ns.cloudflare.com` (`172.64.35.228`, `108.162.195.228`, `162.159.44.228` / IPv6: `2a06:98c1:50::ac40:23e4`, `2606:4700:58::a29f:2ce4`, `2803:f800:50::6ca2:c3e4`)

  * `hera.ns.cloudflare.com` (`172.64.32.162`, `108.162.192.162`, `173.245.58.162` / IPv6: `2606:4700:50::adf5:3aa2`, `2803:f800:50::6ca2:c0a2`, `2a06:98c1:50::ac40:20a2`)

### Interpretation

Confirms basic DNS resolution and delegation visibility without touching the internal lab subnet (`192.168.108.0/24`).

### Evidence

* ![Challenge 3.1 — A, AAAA, and MX Records](Picture%20Folder/ch3.1.png)
* ![Challenge 3.2 — NS Records](Picture%20Folder/ch3.2.png)

## Challenge 4: SNMPwalk

### Objective

Test whether SNMPv1 (`UDP/161`) responds to unauthenticated enumeration with the default `public` community string on Metasploitable 2.

### Lab Environment

* **Attacker VM (Windows):** `192.168.108.128/24` (Command Prompt, Nmap 7.993)

* **Target VM (Metasploitable 2):** `192.168.108.131/24` (`eth0`, MAC `00:0C:29:1D:BC:23`)

### Commands Executed

```cmd
nmap -sU -Pn -p 161 192.168.108.131
nmap -sU -Pn -p 161 --script snmp-sysdescr 192.168.108.131
snmpwalk -v1 -c public 192.168.108.131
```

### Findings

* Both Nmap UDP scans reported `161/udp closed snmp`.

* `snmpwalk` is not installed by default on Windows Command Prompt (`'snmpwalk' is not recognized as an internal or external command`).

* **Conclusion:** Negative finding—SNMP is not listening on UDP port 161 on `192.168.108.131`.

### Evidence

* ![Challenge 4.1 — Nmap UDP 161 Scan](Picture%20Folder/ch4.1.png)
* ![Challenge 4.2 — snmp-sysdescr and snmpwalk Check](Picture%20Folder/ch4.2.png)

## Challenge 5: TTL OS Fingerprinting

### Objective

Perform passive OS fingerprinting using ICMP Echo reply TTL values via Windows Command Prompt.

### Lab Environment

* **Attacker VM (Windows):** `192.168.108.128/24` (Command Prompt)

* **Target VM (Metasploitable 2):** `192.168.108.131/24` (`eth0`)

### Commands Executed

```cmd
ping -n 4 192.168.108.131
ping -n 4 192.168.108.1
ping -n 4 8.8.8.8
```

### Findings

| Target | Replies Received | Observed TTL | OS Guess |
| :--- | :--- | :--- | :--- |
| `192.168.108.131` (Metasploitable 2) | 4/4 (0% loss, avg `1ms`) | `64` | Linux / Unix |
| `192.168.108.1` (Gateway/Host) | 4/4 (0% loss, avg `0ms`) | `128` | Windows |
| `8.8.8.8` (Google DNS) | 4/4 (0% loss, avg `10ms`) | `128` | NAT / Windows proxy reply behavior |

### Evidence

* ![Challenge 5.1 — Ping TTL to Metasploitable 2](Picture%20Folder/ch5.1.png)
* ![Challenge 5.2 — Ping TTL to Gateway and 8.8.8.8](Picture%20Folder/ch5.2.png)

## Challenge 6: Anonymous LDAP Query

### Objective

Check TCP port `389` (LDAP) on Metasploitable 2 and attempt an anonymous LDAP bind.

### Lab Environment

* **Target:** Metasploitable 2 (`192.168.108.131`, TCP `389`)

* **Attacker Machines:** Linux (`zed@zed`) and Windows PowerShell (`192.168.108.128`)

### Commands Executed

```bash
nmap -Pn -p 389 -sV 192.168.108.131
ldapsearch -x -H ldap://192.168.108.131 -b "dc=example,dc=com"
```

```powershell
Test-NetConnection -ComputerName 192.168.108.131 -Port 389
```

### Findings & Analysis

* Nmap reported `389/tcp closed ldap`.

* Windows PowerShell returned `PingSucceeded : True` and `TcpTestSucceeded : False`.

* `ldapsearch` returned `ldap_sasl_bind(SIMPLE): Can't contact LDAP server (-1)`.

* **Conclusion:** Negative finding—no LDAP directory service is exposed on TCP port 389.

### Evidence

* ![Challenge 6.1 — Nmap TCP 389 Scan](Picture%20Folder/ch6.1.png)
* ![Challenge 6.2 — PowerShell Test-NetConnection 389](Picture%20Folder/ch6.2.png)
* ![Challenge 6.3 — ldapsearch Anonymous Bind](Picture%20Folder/ch6.3.png)

## Challenge 7: SMTP VRFY / EXPN

### Objective

Test TCP port `25` (SMTP) on Metasploitable 2 for user enumeration via `VRFY` and `EXPN`.

### Lab Environment

* **Target:** Metasploitable 2 (`192.168.108.131`, TCP `25`)

* **Attacker Machines:** Windows PowerShell (`C:\Users\Zed`) and Linux (`zed@zed`)

### Commands Executed

```cmd
nmap -Pn -p 25 -sV 192.168.108.131
```

```bash
nc 192.168.108.131 25
```

### Findings & Analysis

* **Banner / Service:** `25/tcp open smtp Postfix smtpd` (`220 metasploitable.localdomain ESMTP Postfix (Ubuntu)`).

* **PowerShell `TcpClient` / `nc` Responses:**

  ```text
  BANNER -> 220 metasploitable.localdomain ESMTP Postfix (Ubuntu)
  HELO lab.local -> 250 metasploitable.localdomain
  VRFY root -> 252 2.0.0 root
  EXPN admin -> 502 5.5.2 Error: command not recognized
  QUIT -> 221 2.0.0 Bye
  ```

* **Conclusion:** The SMTP service does not confirm account existence with `250` on `VRFY` (returns `252 2.0.0`) and disables/rejects `EXPN` (`502 5.5.2`).

### Evidence

* ![Challenge 7.1 — Nmap TCP 25 Scan](Picture%20Folder/ch7.1.png)
* ![Challenge 7.2 — Netcat SMTP VRFY/EXPN](Picture%20Folder/ch7.2.png)
* ![Challenge 7.3 — PowerShell TcpClient SMTP Session](Picture%20Folder/ch7.3.png)

## Challenge 8: NTP Enumeration

### Objective

Check UDP port `123` (NTP) and query peer information using `ntpq -p`.

### Lab Environment

* **Target:** Metasploitable 2 (`192.168.108.131`, UDP `123`)

* **Attacker Machines:** Linux (`zed@zed`) / Windows (`192.168.108.128`)

### Commands Executed

```cmd
nmap -Pn -sU -p 123 -sV 192.168.108.131
```

```bash
ntpq -p 192.168.108.131
```

### Findings & Analysis

* Nmap reported `123/udp closed ntp`.

* `ntpq -p` returned `***Socket error; probably ntpd is not running`.

* **Conclusion:** Negative finding—no NTP peer list or upstream clock topology is exposed.

### Evidence

* ![Challenge 8.1 — Nmap UDP 123 Scan](Picture%20Folder/ch8.1.png)
* ![Challenge 8.2 — ntpq -p Output](Picture%20Folder/ch8.2.png)

## Challenge 9: FTP Banner

### Objective

Grab the FTP service banner on TCP port `21` to identify the server software and version.

### Lab Environment

* **Target:** Metasploitable 2 (`192.168.108.131`, TCP `21`)

* **Attacker Machines:** Windows (`192.168.108.128`) and Linux (`zed@zed`)

### Commands Executed

```cmd
nmap -Pn -p 21 -sV 192.168.108.131
```

```bash
nc 192.168.108.131 21
```

### Findings & Analysis

* **FTP Version:** `vsFTPd 2.3.4` (`220 (vsFTPd 2.3.4)` greeting banner).

* **Session Behavior:** Accepted `QUIT` and closed cleanly with `221 Goodbye.`.

* **Security Note:** Unauthenticated banner disclosure exposes the exact version; `vsFTPd 2.3.4` is historically associated with a well-known backdoor advisory.

### Evidence

* ![Challenge 9.1 — Nmap TCP 21 Version Scan](Picture%20Folder/ch9.1.png)
* ![Challenge 9.2 — Netcat FTP Banner](Picture%20Folder/ch9.2.png)

## Challenge 10: Anonymous FTP Login

### Objective

Test whether the FTP service permits anonymous authentication and list readable directories.

### Lab Environment

* **Target:** Metasploitable 2 (`192.168.108.131`, TCP `21`)

* **Attacker Machine:** Windows Command Prompt (`C:\Users\Zed`)

### Command & Output

```text
C:\Users\Zed>ftp 192.168.108.131
Connected to 192.168.108.131.
220 (vsFTPd 2.3.4)
200 Always in UTF8 mode.
User (192.168.108.131:(none)): anonymous
331 Please specify the password.
Password:
230 Login successful.
ftp> ls -la
200 PORT command successful. Consider using PASV.
150 Here comes the directory listing.
drwxr-xr-x    2 0        65534        4096 Mar 17  2010 .
drwxr-xr-x    2 0        65534        4096 Mar 17  2010 ..
226 Directory send OK.
ftp> pwd
257 "/"
ftp> bye
221 Goodbye.
```

### Findings & Analysis

* **Anonymous Access:** Allowed (`230 Login successful.` with username `anonymous` and blank password).

* **Directory Listing:** `ls -la` inside `/` returned only `.` and `..` (empty root directory).

* **Security Note:** Allowing unauthenticated anonymous FTP logins on `vsFTPd 2.3.4` expands the attack surface and should be disabled if public access is not required.

### Evidence

* ![Challenge 10.1 — Anonymous FTP Login Session](Picture%20Folder/ch10.1.png)

## Challenge 11: SMB NSE Enumeration

### Objective

Enumerate SMB on TCP port `445` (and verify NetBIOS/SMB service versions on ports `139` and `445`) against Metasploitable 2 using Nmap NSE scripts from a Windows attacker host.

### Setup

* **Attacker (Windows VM):** `192.168.108.128`

* **Victim (Metasploitable 2):** `192.168.108.131` (`00:0C:29:1D:BC:23`)

### Commands Executed

```cmd
nmap --script smb-os-discovery -p445 192.168.108.131
nmap -p 139,445 -sV 192.168.108.131
nmap --script smb-enum-users -p445 192.168.108.131
```

### Findings

| Target IP | Role | OS / Samba Version | Domain / Workgroup | Enumerated Users | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `192.168.108.131` | Metasploitable 2 (Victim) | Unix (`Samba 3.0.20-Debian`); `Samba smbd 3.X - 4.X` on `139/445` | `localdomain` / `WORKGROUP` | None returned by `smb-enum-users` | FQDN: `metasploitable.localdomain`; system time `2026-12-18T10:30:07-05:00` |

### Evidence

* ![Challenge 11.1 — smb-os-discovery Output](Picture%20Folder/ch11.1.png)
* ![Challenge 11.2 — SMB Version Scan 139/445](Picture%20Folder/ch11.2.png)
* ![Challenge 11.3 — smb-enum-users Output](Picture%20Folder/ch11.3.png)

### Risk & Remediation

* Upgrade `Samba 3.0.20-Debian` to a supported release and restrict TCP `139`/`445` to authorized hosts via firewall rules.

## Challenge 12: Enum4linux

### Objective

Enumerate SMB/RPC information against Metasploitable 2 using `enum4linux -a` to identify the workgroup, OS/Samba build, user accounts, shares, and null-session exposure.

### Setup

* **Attacker:** Linux VM (`zed@zed`) on lab network

* **Victim (Metasploitable 2):** `192.168.108.131`

### Command Executed

```bash
enum4linux -a 192.168.108.131
```

### Findings

| Field | Result |
| :--- | :--- |
| Null Session | Allowed (`''` / `''`) |
| Workgroup / Master | `WORKGROUP` / `METASPLOITABLE` |
| OS / Version | `Samba 3.0.20-Debian` (OS version `4.9`) |
| Users Enumerated | 35 accounts, including `root`, `msfadmin`, `user`, `service`, `postgres`, `mysql`, `www-data` |
| Shares (Anonymous) | `tmp` (Mapping: OK, Listing: OK); `print$`, `opt`, `ADMIN$` (DENIED); `IPC$` (access denied) |
| Password Policy | No policy data returned via null session |

### Evidence

* ![Challenge 12.1 — enum4linux Target Info](Picture%20Folder/ch12.1.png)
* ![Challenge 12.2 — enum4linux Completion](Picture%20Folder/ch12.2.png)

### Risk & Remediation

* Disable null sessions (`restrict anonymous` / Samba guest and IPC restrictions) so unauthenticated callers cannot list accounts or shares.

* Remove or restrict anonymous read access on the `tmp` share and audit all 35 exposed accounts.

* Upgrade `Samba 3.0.20-Debian` to a supported release and restrict TCP `139`/`445` to authorized hosts via firewall rules.

## Challenge 13: NFS Exports

### Objective

Enumerate NFS exports and supporting RPC services on Metasploitable 2 using `showmount -e` and `rpcinfo -p`.

### Setup

* **Attacker:** Linux VM (`zed@zed`) on lab network

* **Victim (Metasploitable 2):** `192.168.108.131`

### Commands Executed

```bash
showmount -e 192.168.108.131
rpcinfo -p 192.168.108.131
```

### Findings

| Export Path | Allowed Clients / Scope | RPC / NFS Services Observed | Notes |
| :--- | :--- | :--- | :--- |
| `/` | `*` (wildcard / all hosts) | `portmapper` (`111`), `nfs` (`2049`), `mountd` (`33646/tcp`, `46917/udp`), `nlockmgr`, `status` | High-risk root export |

### Evidence

* ![Challenge 13.1 — showmount -e Output](Picture%20Folder/ch13.1.png)
* ![Challenge 13.2 — rpcinfo -p Output](Picture%20Folder/ch13.2.png)

### Risk & Remediation

* Remove wildcard (`*`) exports from `/etc/exports` and restrict mounts to explicitly trusted IP addresses or subnets.

* Avoid exporting `/` directly; limit exports to dedicated directories and enforce `root_squash` (and read-only permissions where write access is not required).

* Block RPC/NFS ports (`111`, `2049`, and dynamic `mountd`/`nlockmgr`/`status` ports) at the firewall or disable NFS if unused.