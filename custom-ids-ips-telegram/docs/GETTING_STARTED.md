# Getting Started (Easy Guide)

This guide is written in simple English. It tells you **exactly what to open, what to type, and in what order**, on two computers (virtual machines):

- 🟢 **Ubuntu** = the "target" computer. This is the one we protect.
- 🔴 **Kali Linux** = the "attacker" computer. This is the one we use to test the attack.

Both run inside VMware, on the same network, so they can talk to each other.

> ⚠️ Only do these attacks on your own virtual machines. Never attack a real computer or a computer that is not yours.

---

## Part A — Set up the Ubuntu machine (the target)

### A1. Open a terminal on Ubuntu

Click the terminal icon, or press `Ctrl + Alt + T`.

### A2. Install the programs we need

Copy and paste this, then press Enter:

```bash
sudo apt update
sudo apt install -y openssh-server rsyslog apache2 php libapache2-mod-php xrdp tshark python3-requests
```

This installs:
- `openssh-server` → lets other computers log in remotely (SSH)
- `apache2` + `php` → a small website server, for the fake login page
- `xrdp` → lets other computers connect using Remote Desktop
- `tshark` → lets our script watch network traffic
- `python3-requests` → lets our Python script send Telegram messages

### A3. Turn the services on

```bash
sudo systemctl enable --now ssh rsyslog apache2 xrdp
```

### A4. Find this computer's IP address and network card name

```bash
ip -br a
```

You will see something like:

```
ens33   UP   192.168.56.10/24
```

Write down:
- The **name** (example: `ens33`) → this is called the "interface"
- The **IP address** (example: `192.168.56.10`)

You will need both later.

### A5. Get the project files

If you received this project as a ZIP file, copy it to Ubuntu and unzip it:

```bash
unzip custom-ids-ips-telegram.zip
cd custom-ids-ips-telegram
```

### A6. Put the fake login page on the website

```bash
sudo cp web/login.html web/login.php /var/www/html/
```

### A7. Create a test user account (for the RDP test)

```bash
sudo adduser testinguser
```

It will ask you to create a password. Remember it, we don't need it again right now.

---

## Part B — Create a Telegram bot (so it can send you alerts)

A "bot" is just a robot account inside Telegram that can send you messages automatically.

### B1. Open Telegram and search for `BotFather`

BotFather is an official Telegram account that creates bots for you.

### B2. Send this message to BotFather

```
/newbot
```

It will ask for a **name** (anything you like, example: `My IDS Bot`) and a **username** (must end with `bot`, example: `myids_alert_bot`).

### B3. Copy the token it gives you

BotFather will reply with a long code called a **token**. It looks like this (example only, not real):

```
123456789:ABCDefGhIJKLmnopQRSTUVwxyz
```

📌 **This token is like a password.** Do not share it, do not put it in your code, and do not post it online.

### B4. Say hello to your own bot

Search for your bot's username in Telegram and send it any message, like `hi`. This step is required, or the next step won't work.

### B5. Find your Chat ID

Open this link in any browser, replacing `<TOKEN>` with your real token:

```
https://api.telegram.org/bot<TOKEN>/getUpdates
```

Look for a number next to `"chat":{"id":`. That number is your **Chat ID**. Write it down.

---

## Part C — Set up the project settings

### C1. Go into the project folder (if not already there)

```bash
cd custom-ids-ips-telegram
```

### C2. Create your settings file

```bash
cp .env.example .env
nano .env
```

### C3. Fill in these lines (use your own values)

```
BOT_TOKEN=123456789:ABCDefGhIJKLmnopQRSTUVwxyz
CHAT_ID=987654321
INTERFACE=ens33
```

Use the token and chat ID from Part B, and the interface name from step A4.

Press `Ctrl + O` then `Enter` to save, then `Ctrl + X` to exit.

### C4. Test that Telegram works

```bash
sudo python3 ids_telegram.py --test
```

Check your Telegram app. You should receive a test message. If not, check your token and chat ID again.

---

## Part D — Start the detector

On Ubuntu, run:

```bash
sudo python3 ids_telegram.py
```

Leave this window open. You should see messages like:

```
[INFO] Monitoring SSH brute force (/var/log/auth.log)
[INFO] Monitoring web login brute force (/var/log/apache2/access.log, POST /login.php)
[INFO] Monitoring RDP brute force (tshark on ens33, port 3389)
```

This means it is now watching. Keep this terminal running and open a **new terminal window** for the next steps if you need to type more commands on Ubuntu.

---

## Part E — Attack from the Kali Linux machine

### E1. Open a terminal on Kali Linux

### E2. Install the attack tools (only if not already installed)

```bash
sudo apt update
sudo apt install -y hydra hping3
```

### E3. Copy the wordlists

Copy the `attacker/users.txt` and `attacker/passwords.txt` files from this project onto Kali, or simply re-create them with a text editor.

### E4. Find the Ubuntu machine's IP address

Use the IP address you wrote down in step A4 (example: `192.168.56.10`). We will call it `<TARGET_IP>` below — replace it with the real number.

### E5. Try the SSH attack

```bash
hydra -t 4 -L users.txt -P passwords.txt ssh://<TARGET_IP>
```

### E6. Try the website login attack

```bash
hydra -L users.txt -P passwords.txt <TARGET_IP> http-post-form "/login.php:user=^USER^&pass=^PASS^:Login failed"
```

### E7. Try the RDP attack

```bash
hydra -t 1 -L users.txt -P passwords.txt rdp://<TARGET_IP>
```

### E8. Try an RDP flood (press `Ctrl + C` to stop it)

```bash
sudo hping3 -S -p 3389 --flood <TARGET_IP>
```

---

## Part F — Check the result

1. Look at the **Ubuntu terminal** running the Python script. You should see lines starting with `[ALERT]`.
2. Look at your **Telegram app**. You should receive matching alert messages within a few seconds, showing the Kali machine's IP address.

That's it — the attack was detected and you were notified automatically. 🎉

---

## Common problems

| What you see | What it means | What to do |
|---|---|---|
| `Waiting for /var/log/auth.log to appear` | The log file doesn't exist yet | Run `sudo systemctl enable --now rsyslog`, then try again |
| No message on Telegram | Settings are wrong | Run `sudo python3 ids_telegram.py --test` again and double check your token and chat ID |
| `tshark exited` | Wrong network card name | Run `ip -br a` again and fix `INTERFACE` in `.env` |
| Hydra says "valid password found" for the website, but it's wrong | The expected failure text doesn't match | Make sure you copied the `hydra` command exactly as shown in step E6 |
| Very few SSH attempts happen | SSH slows down repeated logins on purpose | This is normal; try `-t 4` as shown above |

---

## When you are done testing

Turn the test services off so they don't keep running:

```bash
sudo systemctl disable --now xrdp apache2 ssh
sudo rm /var/www/html/login.html /var/www/html/login.php
sudo deluser --remove-home testinguser
```
