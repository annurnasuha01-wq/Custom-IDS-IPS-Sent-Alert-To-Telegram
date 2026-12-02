<div align="center">

# 🛡️ Custom IDS/IPS with Real-Time Telegram Alerting

### A small system that detects brute-force login attacks and sends instant alerts

![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Ubuntu](https://img.shields.io/badge/Ubuntu-Target%20%2F%20IDS%20Host-E95420?style=for-the-badge&logo=ubuntu&logoColor=white)
![Kali](https://img.shields.io/badge/Kali%20Linux-Attacker-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)
![Telegram](https://img.shields.io/badge/Telegram-Bot%20API-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)
![Status](https://img.shields.io/badge/Status-Lab%20Project-success?style=for-the-badge)

</div>

---

## 📌 What is this project?

Hackers often try to break into computers by guessing usernames and passwords over and over, very fast. This is called a **brute-force attack**. It can target:

- **SSH** (remote terminal login)
- **A website login page**
- **RDP** (remote desktop)

This project is a small program (written in Python) that **watches for this kind of attack and sends an alert to a phone instantly**, using a Telegram bot. The goal is simple: instead of finding out about an attack days later by reading log files, the admin gets a message within seconds while it is happening.

This was built and tested in a **home lab** using two virtual machines: one machine as the "victim/server" (Ubuntu) and one as the "attacker" (Kali Linux), both inside VMware.

---

## 🎯 Why this project matters

| Skill shown | Where it is used |
|---|---|
| Linux system administration | Setting up SSH, Apache web server, RDP on Ubuntu |
| Python scripting | Reading log files live, pattern matching, multi-threading |
| Network security concepts | Brute-force attacks, packet capture, detection thresholds |
| Offensive security tools | Using Hydra and hping3 to simulate real attacks |
| Automation / alerting | Telegram Bot API integration for real-time notification |
| Secure coding habits | Secrets kept out of code, environment-variable config |

---

## 🏗️ How it works (simple version)

```mermaid
flowchart LR
    subgraph ATT["🔴 Attacker machine (Kali Linux)"]
        H["Hydra<br/>tries many usernames/passwords"]
    end

    subgraph VIC["🟢 Target machine (Ubuntu)"]
        S["SSH service"]
        W["Website login page"]
        R["Remote Desktop (RDP)"]
        IDS{{"Python script<br/>(the detector)"}}
        S --> IDS
        W --> IDS
        R --> IDS
    end

    H --> S
    H --> W
    H --> R
    IDS ==>|"sends alert"| TG["📱 Telegram app<br/>on admin's phone"]
```

**Step by step:**
1. The attacker machine tries to log in many times with different passwords.
2. On the target machine, every login attempt is written into a log file (for SSH and the website) or can be seen in the network traffic (for RDP).
3. The Python script is always reading these logs and watching the network in the background.
4. If it counts too many failed attempts from the same IP address in a short time, it decides this is an attack.
5. It immediately sends a message to Telegram with the attacker's IP and details.

---

## 🔎 What counts as "an attack"?

The script does not alert on the very first wrong password — that would just be a normal typo. It only alerts when there are **many attempts in a short time window**, which is how a brute-force tool behaves.

| Attack type | What it reads | Default rule |
|---|---|---|
| SSH brute force | `/var/log/auth.log` | 5 or more failed logins within 60 seconds from the same IP |
| Website login brute force | Apache's `access.log` | 5 or more login attempts within 60 seconds from the same IP |
| RDP brute force | Live network traffic (captured with `tshark`) | 20 or more connection attempts within 60 seconds from the same IP |

After one alert is sent, the script waits a short cooldown before sending another alert for the same IP, so the admin's phone does not get flooded with messages.

---

## 🧰 Tools used

| Purpose | Tool |
|---|---|
| Write the detector | Python 3 |
| Target services | OpenSSH, Apache + PHP, xrdp (all on Ubuntu) |
| Simulate attacks | Hydra, hping3 (both on Kali Linux) |
| Capture network traffic | tshark |
| Send alerts | Telegram Bot API |
| Virtual lab | VMware (two virtual machines) |

---

## 📁 What's in this folder

```
.
├── ids_telegram.py          # The detector script (the main program)
├── requirements.txt         # One Python package needed (requests)
├── .env.example             # Fill in your own settings here, then rename to .env
├── web/
│   ├── login.html           # A simple demo login page (for testing only)
│   └── login.php            # The code behind that demo login page
├── attacker/
│   ├── users.txt            # Sample list of usernames to test with
│   └── passwords.txt        # Sample list of passwords to test with
├── docs/
│   ├── GETTING_STARTED.md   # Easy step-by-step guide, written for beginners
│   └── screenshots/         # Photos of the project running
├── .gitignore
└── README.md                # This file
```

👉 **New to this project? Open [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md) first.** It explains, in plain simple steps, exactly what to open, what to type, and in which order, on both machines.

---

## 🚀 Quick summary of the steps

1. Set up two virtual machines: one Ubuntu (target), one Kali Linux (attacker).
2. On Ubuntu, install SSH, Apache, and xrdp, then copy this project onto it.
3. Create a Telegram bot (free, takes 2 minutes, done by chatting with "BotFather" inside Telegram).
4. Put the bot's secret key into a settings file (`.env`) — never type it directly into the code.
5. Run the Python script on Ubuntu. It starts watching for attacks.
6. On Kali Linux, run Hydra (and hping3 for RDP) to simulate an attack.
7. Watch the alert appear instantly on Telegram.

Full details with exact commands: [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md).

---

## 📊 Result

All three attack types were tested and detected successfully. Each time, an alert reached Telegram within seconds, showing the attacker's IP address and attack details. (IP addresses are blurred below on purpose.)

| Step | Screenshot |
|---|---|
| 1. Install required packages on Ubuntu | `docs/screenshots/01_install_packages.png` |
| 2–3. Prepare username / password wordlists on Kali | `docs/screenshots/02_wordlist_users.png`, `03_wordlist_passwords.png` |
| 4–5. Demo login page (code + browser view) | `docs/screenshots/04_demo_login_code.png`, `05_demo_login_page.png` |
| 6. SSH attack running + detector console | `docs/screenshots/06_ssh_attack_and_ids_console.png` |
| 9. RDP attack + detector console | `docs/screenshots/09_rdp_ids_console.png` |

### 📱 Telegram alerts in action

**SSH brute force detected:**

![SSH Telegram alert](docs/screenshots/07_ssh_telegram_alerts.png)

**Web login brute force detected:**

![Web login Telegram alert](docs/screenshots/08_web_telegram_alerts.png)

**RDP brute force detected:**

![RDP Telegram alert](docs/screenshots/10_rdp_telegram_alerts.png)

---

## 🗺️ Possible improvements (future work)

- Automatically block the attacker's IP address, not just alert (turning the IDS into a true IPS)
- A settings file to adjust rules without editing code
- A simple dashboard showing attack history
- Running the script automatically every time the server starts

---

## ⚠️ Important note

This project was built **only for learning, in a private lab with virtual machines the authors own**. The attack tools shown here (Hydra, hping3) must never be used against a system without clear, written permission from its owner. Doing so without permission is illegal.

---

## 👤 Author & Usage

Developed by **Annur Nasuha**. GitHub: [@annurnasuha01-wq](https://github.com/annurnasuha01-wq)

© 2026 Annur Nasuha. **All rights reserved.**

This repository is shared to show the project. Please contact the author before reusing the code.
