# CAP3008 Practical Lab Guide: Securing and Testing VAULTORA

Every practical in the syllabus is performed **against Vaultora, your own system**. Scan, sniff and capture only your own machine/lab network.
Run Vaultora first (`./build/vaultora` from the project root, browse to http://127.0.0.1:8080). Capture on interface `lo` (loopback).
Make a folder for evidence: `mkdir -p evidence && cd evidence` (run tools from the project root, adjust paths).

## Practical 1: Introduction to IDS tools
| Tool | What it is | Role in this project |
|---|---|---|
| Snort | signature-based network IDS/IPS (sniffer, logger, NIDS modes) | detects weak or attack traffic using `lab/local.rules` |
| Wireshark | GUI packet analyser | inspect Vaultora's HTTP traffic |
| tshark | CLI Wireshark | scripted capture and field extraction |
| nmap | scanner | finds open ports/services (attack surface) |
| tcpdump / dumpcap / capinfos | capture tools / capture statistics | evidence files and reports |
| KFSensor | Windows honeypot IDS | detects scans on a decoy host, complements Vaultora honey entries |

Install on Kali: `sudo apt install -y snort wireshark tshark tcpdump nmap` (dumpcap/capinfos come with wireshark-common). Verify: `snort -V`, `wireshark --version`, `nmap --version`, `tshark -v`.
The syllabus says Snort 2.x. If `snort -V` shows Snort 3, the commands below still mostly work; use `lab/local.rules` with `-R` and a `snort.lua` config.

## Practical 2: Packet sniffing and port scanning (nmap)
**Host scan** (target: your Vaultora machine)
```bash
nmap 127.0.0.1                         # basic scan
nmap -sS -sV -p- 127.0.0.1 -oN evidence/host_scan.txt   # SYN scan, all ports, service version
nmap -A -p 8080 127.0.0.1              # OS/service detail for Vaultora port
```
Expected: 8080/tcp open http. Explain that only one port is exposed.
**Network scan** (your own lab subnet only, e.g. Kali + a second VM on a host-only network)
```bash
ip -br a                               # find your subnet, e.g. 192.168.56.0/24
nmap -sn 192.168.56.0/24               # host discovery (ping scan)
nmap -sS -sV 192.168.56.0/24 -oN evidence/net_scan.txt
```
Also scan Vaultora from the second VM: `nmap -p 8080 <kali-ip>` should show closed/filtered, because Vaultora binds to 127.0.0.1 only. This is the host-firewall/localhost-binding evidence.

## Practical 3: Signature-based detection using Snort
Rules are in `lab/local.rules`; config in `lab/snort.conf`.
**Packet sniffer mode** (just displays packets)
```bash
sudo snort -v -i lo                    # headers
sudo snort -vde -i lo                  # headers + payload + link layer
```
Open Vaultora and use it; screenshot packets to port 8080.
**Packet logger mode** (writes packets to disk)
```bash
mkdir -p evidence/snortlog
sudo snort -dev -i lo -l evidence/snortlog -b          # -b = binary tcpdump format
sudo snort -r evidence/snortlog/snort.log.* -v          # read it back
```
**NIDS / signature-based detection**
```bash
sudo snort -c lab/snort.conf -i lo -A console -q -l evidence/snortlog
```
Trigger each signature, screenshot the alert:
| Action | Alert |
|---|---|
| Unlock in the browser | 1000001 password in clear, 1000002 cookie in clear |
| Wrong password (try 3 times) | 1000004 failed login |
| Reveal a honey entry | 1000005 suspicious activity |
| `nmap -sS -p 1-1000 127.0.0.1` | 1000003 possible port scan |
| `ping -c 2 127.0.0.1` | 1000006 ICMP |
Explain: a signature is a pattern (content/flags/threshold) matched against packets. Mention limitation: signatures miss unknown attacks.

## Practical 4: Modes of Wireshark and tshark
**Sniffer mode (live display)**
```bash
wireshark -i lo -k -f "tcp port 8080"      # GUI live capture
sudo tshark -i lo -f "tcp port 8080"       # CLI live display (Ctrl+C to stop)
```
Useful display filters: `http`, `http.request.method == "POST"`, `http.cookie`, `http.set_cookie`, `ip.addr == 127.0.0.1 && tcp.port == 8080`.
**Logger mode (save to file)**
Wireshark: Capture > Options > Output tab > choose file `evidence/wireshark.pcapng`, start capture. Or File > Save As after capture.
```bash
sudo tshark -i lo -f "tcp port 8080" -w evidence/tshark.pcapng -a duration:60
tshark -r evidence/tshark.pcapng -Y http -T fields -e frame.number -e http.request.method -e http.request.uri
```
Do not hide the finding: capture shows HTTP is unencrypted on loopback.

## Practical 5: Inspecting HTTP traffic (on your own Vaultora)
Start a capture, then log in via the browser:
```bash
sudo tcpdump -i lo -A -s0 "tcp port 8080" | grep -iE "cookie|password"
```
**Grab the cookie**: the login response carries `Set-Cookie: vsid=...; HttpOnly; SameSite=Strict`, and later requests send `Cookie: vsid=...`.
```bash
tshark -r evidence/tshark.pcapng -Y "http.set_cookie || http.cookie" -T fields -e http.set_cookie -e http.cookie
```
In Wireshark: filter `http.cookie`, right-click packet > Follow > HTTP Stream.
**Grab the plain-text password**: the unlock request body `{"password":"..."}` is visible:
```bash
tshark -r evidence/tshark.pcapng -Y 'http.request.method=="POST"' -T fields -e http.request.uri -e http.file_data
```
Follow > HTTP Stream also shows it. Use a throw-away test password for this demo.
**Findings to write**: HttpOnly stops JavaScript from reading the cookie but not a network sniffer; the real fix is TLS (HTTPS) plus the `Secure` cookie flag, which is the project's stated future work. Compare: a vault file at rest is encrypted, but data in transit on plain HTTP is not.

## Practical 6: tcpdump and its commands
```bash
tcpdump -D                                  # list interfaces
sudo tcpdump -i lo -c 20                    # capture 20 packets
sudo tcpdump -i lo -n tcp port 8080         # numeric, filter by port
sudo tcpdump -i lo -A tcp port 8080         # show ASCII payload
sudo tcpdump -i lo -X -c 5 tcp port 8080    # hex + ASCII
sudo tcpdump -i lo -w evidence/tcpdump.pcap tcp port 8080 -c 200   # write
tcpdump -r evidence/tcpdump.pcap -n         # read
tcpdump -r evidence/tcpdump.pcap 'tcp[tcpflags] & tcp-syn != 0' -n   # SYN packets
```

## Practical 7: dumpcap and its commands
dumpcap is the lightweight capture engine Wireshark/tshark use.
```bash
dumpcap -D                                  # list interfaces
sudo dumpcap -i lo -f "tcp port 8080" -w evidence/dumpcap.pcapng -a duration:30
sudo dumpcap -i lo -f "tcp port 8080" -w evidence/ring.pcapng -b filesize:100 -b files:3   # ring buffer
```
## Practical 8: capinfos and its commands
```bash
capinfos evidence/dumpcap.pcapng            # full summary
capinfos -c -u -d -a -e evidence/dumpcap.pcapng   # packet count, duration, data size, start/end time
capinfos -T -m evidence/*.pcap*             # tab-separated table for several files
```
Put the output in your report as evidence of each capture.

## Practical 9: KFSensor (honeypot)
KFSensor runs on Windows. Use a Windows VM on a host-only network with KFSensor (trial) running, then from Kali:
```bash
nmap -sS -sV <windows-vm-ip>
```
Screenshot KFSensor's event log showing the scan and the emulated services touched. Link it to Vaultora: both use **decoys that no legitimate user touches** (KFSensor = fake services, Vaultora = honey credentials), so any interaction is a high-confidence alert.

## Mapping summary
| Syllabus practical | Done on Vaultora by |
|---|---|
| nmap host/network | attack surface of port 8080, localhost binding proof |
| Snort sniffer/logger/signature | `lab/local.rules` detects cookie/password/scan/failed login/honey event |
| Wireshark/tshark sniffer & logger | capture and filter Vaultora HTTP |
| HTTP cookie & plaintext password | demonstrated on own app, leads to TLS recommendation |
| tcpdump/dumpcap/capinfos | evidence capture and statistics |
| KFSensor | honeypot concept paired with Vaultora honey entries |

## Evidence checklist for the report
Screenshots for each practical, saved `.pcap/.pcapng` files, Snort alert output, `capinfos` output, `events.log`, and a short "finding -> fix" table (plaintext HTTP -> add TLS; no hard lockout -> add attempt limit).
