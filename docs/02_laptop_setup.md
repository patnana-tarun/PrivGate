# 🛠️ 02 · Set up the laptop

⬅️ [01 · Concepts](01_concepts.md) · 📚 [All docs](README.md)

You write and compile on the laptop; everything runs on the Raspberry Pi. **No virtual machine is needed.**
This guide is for **Ubuntu Desktop 24.04 LTS, 64-bit x86** (officially supported by QNX SDP 8.0). Commands go in a terminal (**Ctrl+Alt+T**); `~` means your home folder.

⏳ **Start with step 3 first.** The QNX licence can take up to an hour to appear. Do step 1 while you wait.

---

## ✅ Step 1 · Base tools and Wireshark

```sh
sudo apt update
sudo apt install -y build-essential git openssh-client wireshark
```

1. During the Wireshark install, a screen asks *"Should non-superusers be able to capture packets?"* Choose **Yes**.
2. Let your user capture without `sudo`:
   ```sh
   sudo usermod -aG wireshark $USER
   ```
3. **Log out and log back in** (or reboot). Check with `groups`: the list must contain `wireshark`.

**Why:** `build-essential` gives `gcc` and `make` for the laptop tests; Wireshark records and opens captures; `ssh`/`scp` copy files to the Pi.

## 🎫 Step 2 · Already have Momentics?

Check the version in Momentics: **Help → About**. The Raspberry Pi image is built on **SDP 8.0**. If you have 7.1, install 8.0 next to it (steps 3–5).

## 🔑 Step 3 · myQNX account and free licence

1. Create an account at [qnx.com/account/login.html](https://www.qnx.com/account/login.html) (a college e-mail works) and verify it.
2. While logged in, open [qnx.com/getqnx](https://www.qnx.com/getqnx), accept the **non-commercial** licence terms and request the free **QNX SDP 8.0** licence.
3. Open the **myQNX License Manager** ([qnx.com/account/dashboard](https://www.qnx.com/account/dashboard)), accept the licence into your account, then **deploy it to yourself**.
4. Wait. Until the licence appears (up to 1 hour), the Software Center download page asks for a serial number. That only means "not deployed yet".
5. Each team member needs their own account and licence (it is single-user).

## 📥 Step 4 · QNX Software Center

1. On the QNX download page, while logged in, download **QNX Software Center 2.0 – Linux Hosts** (version 2.0.4 or later). It is a `.run` file.
2. Install it from the Downloads folder (**not** with `sudo`):
   ```sh
   cd ~/Downloads
   chmod +x qnx-setup-*.run
   ./qnx-setup-*.run
   ```
   Accept the licence and the default folder `~/qnx/qnxsoftwarecenter`.
3. Start it from the app menu, or with `~/qnx/qnxsoftwarecenter/qnxsoftwarecenter`, and log in with your myQNX account.

## 🧱 Step 5 · QNX SDP 8.0 and Momentics IDE

1. In Software Center: **Add Installation** → **QNX Software Development Platform 8.0** (`com.qnx.qnx800`). Accept the default folder `~/qnx800` → **Next** → **Finish**. It downloads several GB.
2. **Add Installation** again → expand **QNX Momentics IDE** → tick it → **Next** → **Finish**.
3. Start Momentics with `~/qnx/qnxmomenticside/qde` (some versions: `~/qnxmomenticside/qde`; check with `ls ~/qnx`). Accept the default workspace.

📌 **Your SDP folder** is where `qnxsdp-env.sh` lives. The Makefile looks in `~/qnx800`, `~/qnx/qnx800` and `~/qnx/qnx805`. If yours is elsewhere, build with `make QNX_BASE=/path/to/sdp`.

## 🍓 Step 6 · The Raspberry Pi image (download now, use later)

1. In Software Center, open your SDP 8.0 installation → **Available** → **Reference Images**.
2. Install **QNX SDP 8.0 Quick Start Target Image for Raspberry Pi 4** (`com.qnx.qnx800.quickstart.rpi4`).
3. It lands in `<SDP>/images/`. Recent versions come as split parts (`*.tar.gz.0`, `.1`, `.2`) with an `unpack_rpi4_image.sh` script. Run that script in the same folder; it writes `rpi4/rpi4.img` (about 12.5 GB).
   ```sh
   cd ~/qnx800/images/rpi4 && ./unpack_rpi4_image.sh
   ```
   After unpacking you may delete the `.tar.gz.*` parts to free about 2 GB.

## 💿 Step 7 · Raspberry Pi Imager

```sh
sudo snap install rpi-imager
```

---

## ✔️ Check before moving on

- [ ] Wireshark opens and lists your network interfaces (needs the `wireshark` group, step 1).
- [ ] Software Center shows **SDP 8.0** and **Momentics IDE** as installed.
- [ ] Momentics starts and shows the workbench.
- [ ] `source ~/qnx800/qnxsdp-env.sh && which qcc` prints a path inside your SDP folder.
- [ ] The Pi image `rpi4.img` exists.
- [ ] Raspberry Pi Imager opens.

---

➡️ **Next:** [03 · Build and test](03_build_and_test.md)
