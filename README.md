<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="NetHawk">
  </picture>
</p>
<!-- /logo -->

# NetHawk

NetHawk reads a packet capture and rebuilds the attack in it. It groups the packets into conversations, flags the suspicious ones, and joins what it finds on each host into one incident with a timeline, a confidence figure and a written summary.

It is a Python tool with no dependencies, and the same engine also runs in the browser: [open the demo](https://siteq8.github.io/NetHawk/), sign in with the account that is already filled in, and choose one of five sample captures or a file of your own. The file is read in the browser and is not uploaded.

<img src="docs/gui.png" width="820" alt="An intrusion in NetHawk: the hosts by risk on the left, the attack laid out in time on the right, and under it what the first host did">

## What it prints

The repository holds a small capture of an intrusion. This is the tool's own output for it:

```
$ nethawk analyze examples/sample.pcap
NetHawk report
capture   examples/sample.pcap
packets   302    flows 44    duration 21m 0s    started 2024-05-14 09:15:00 UTC
hosts     5 internal, 3 external

Top risk hosts
   70  192.168.1.42
   25  192.168.1.55

Incidents
  [1] 192.168.1.42  Possible command and control with data exfiltration  confidence 75%
      timeline:
        09:15:03  DNS query for cdn.telemetry-sync.net
        09:15:04  Periodic beaconing to 203.0.113.66 (cdn.telemetry-sync.net) begins, about every 60s
        09:15:04  First connection to 203.0.113.66
        09:35:00  Large outbound transfer to 198.51.100.23 (backup-sync.example) detected
        09:35:00  First connection to 198.51.100.23
```

The full text also holds a summary of each incident and the findings behind it.

## What it looks for

Every finding keeps the numbers that produced it and the ATT&CK technique it maps to. These are the default limits, and the ones marked with an option can be changed on the command line.

| Finding | Fires when | ATT&CK |
|---|---|---|
| Port scan | One host tries 15 ports on another (`--scan-min-ports`), or one port on 15 hosts (`--scan-min-hosts`), and most tries go unanswered | T1046 |
| Fan out | An inside host tries 50 outside hosts and most do not answer | T1046 |
| DNS tunneling | 20 different, random looking subdomains are asked for under one domain | T1071.004 |
| Failed lookups | 20 lookups fail, and they are at least half of the answers | T1568.002 |
| Beaconing | 8 connections (`--beacon-min-conns`) at a steady interval of 10 seconds or more (`--beacon-min-interval`) | T1071 |
| Large upload | 5 MB (`--exfil-min-bytes`) leave for one outside host, at least five times what comes back | T1048 |
| Clear text credentials | An HTTP authorization header travels without TLS | T1552 |
| Clear text service | FTP, Telnet, POP3 or IMAP is in use | T1040 |
| Long connection | One connection lasts an hour and carries 100 KB | T1572 |
| Automation agent | The user agent is a script or a tool, such as curl, wget or python-requests | T1071.001 |
| Known indicator | An address or name from the list you pass with `--iocs` appears | T1071 |

## Install

It needs Python 3.9 or later and nothing else.

```bash
git clone https://github.com/SiteQ8/NetHawk.git
cd NetHawk
pip install .
```

It also runs from the clone without being installed:

```bash
python -m nethawk analyze examples/sample.pcap
```

## Use

```bash
nethawk analyze capture.pcap                             # the report as text
nethawk analyze capture.pcap --format json > report.json
nethawk analyze capture.pcap --format html -o report.html
nethawk analyze capture.pcap --iocs iocs.txt             # one address or domain on each line
nethawk flows capture.pcap --sort bytes --limit 40       # the conversations, largest first
```

On a busy network raise the limits until what remains is worth reading:

```bash
nethawk analyze capture.pcap --beacon-min-conns 12 --exfil-min-bytes 20000000 --scan-min-ports 25
```

`analyze` returns 0 when the capture was read and 2 when the file is missing or is not a capture.

## The page on your own machine

```bash
nethawk serve          # then open http://127.0.0.1:8080
nethawk serve --open   # opens it for you
```

It is the page of the demo, served by the standard library with no outside resources. It has five views of a capture: the incidents, the findings with their ATT&CK techniques, the conversations, a map of who talked to whom, and the traffic over time. Press a host and every view keeps only what concerns it.

<img src="docs/gui_network.png" width="820" alt="The network view: each host is a circle sized by its traffic, and the lines between them are the conversations">

Other programs can use the same server. It listens on localhost unless you give it another address:

```bash
curl --data-binary @capture.pcap http://127.0.0.1:8080/api/analyze
```

## The report to attach to a ticket

`--format html` writes one file with no outside resources, which opens anywhere and prints on white.

<img src="docs/dashboard.png" width="820" alt="The report NetHawk writes: the facts of the capture and the hosts by risk on the left, the incidents on the right, and all the findings below">

## How it works

```
capture > packets > conversations > findings > incidents > report
```

The reader takes pcap and pcapng in either byte order. A pcap file is read one packet at a time, so a large one is not loaded whole, while a pcapng file goes into memory first. The decoder knows Ethernet with stacked VLAN tags, Linux cooked capture, raw IP, IPv4 and IPv6, TCP, UDP and ICMP, and it picks up DNS names and answers, the server name in TLS and HTTP hosts on the way. The detectors run over the conversations and the DNS events. Then the findings of each inside host are put together, each address is tied back to the name that led to it, and the events are laid out in time.

Transfer sizes come from the packet headers, so they are right even when the capture kept only the start of each packet.

| Path | What it holds |
|---|---|
| `nethawk/pcap.py`, `decode.py`, `apps.py` | The readers: files, packets, then DNS, TLS and HTTP |
| `nethawk/flows.py` | Conversations and which hosts are inside |
| `nethawk/detect.py` | The detectors and their limits |
| `nethawk/correlate.py`, `analyzer.py` | Incidents, timelines and the risk of each host |
| `nethawk/report.py`, `serve.py` | Text, JSON and HTML output, and the local page |
| `docs/` | The demo, with the engine written again in JavaScript |
| `examples/` | The sample capture and the script that makes it |
| `tests/` | Tests on packets built by hand: `python -m unittest discover -s tests` |

## Limits

- It only reads captures. It never sends, injects or changes traffic, and it does not capture live.
- It sees what the packets show. It cannot look inside TLS, and a finding is a lead to check, not proof.
- The five samples in the demo are made up: every host, domain and organization in them is fictional, and their results only show how the tool works. A capture you open yourself is read for real.

Use it only on captures of systems you own or have written permission to test, or on evidence handed to you for an investigation.

What comes next is in [ROADMAP.md](ROADMAP.md), what changed is in [CHANGELOG.md](CHANGELOG.md), and [CONTRIBUTING.md](CONTRIBUTING.md) explains how to add a detector.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

NetHawk is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). When a detector is added, or tuned after a run on real traffic, the chapters’ account of what an attack looks like on the network is checked against it. It adds:

- What an attack looks like in the traffic, from a call home every minute to a large upload (chapter 8, Network and Cloud Security, Residency and Sovereignty)
- Five sample captures to practise hunting on, each sign tied to its ATT&CK technique (chapter 19, Security Operations, Threat Intelligence and Incident Response)
- An incident timeline built from packets alone, with the evidence behind it (chapter 19, Security Operations, Threat Intelligence and Incident Response)

The [About page](https://siteq8.github.io/NetHawk/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

&rlm;NetHawk أداة لمحلل الأمن تقرأ ملف الحزم الملتقطة من الشبكة (pcap) وتعيد ترتيب الهجوم كما وقع: أي جهاز بدأه، وماذا فعل، ومتى.

أعدها [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

حين يضاف إلى الأداة كاشف جديد أو تعدل حدوده بعد تجربته على حركة حقيقية، يراجع عليه وصف علامات الهجوم في فصل الشبكات.

- علامات الهجوم كما تظهر في حركة الشبكة، من اتصال يتكرر كل دقيقة إلى رفع كبير نحو الخارج (الفصل 7، أمن الشبكات)
- خمسة ملفات جاهزة للتدريب على صيد التهديدات، كل علامة فيها مربوطة بتقنيتها في ATT&CK (الفصل 14، مراقبة الأمن والعمليات الأمنية)
- خط زمني لحادثة يبنى من الحزم وحدها ومعه الدليل الذي قام عليه (الفصل 15، الاستجابة للحوادث والتحقيق الرقمي)

في [صفحة عن الأداة](https://siteq8.github.io/NetHawk/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
