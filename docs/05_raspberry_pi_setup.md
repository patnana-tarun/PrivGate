# 🍓 05 · Set up the Raspberry Pi

⬅️ [04 · Record with Wireshark](04_wireshark_recording.md) · 📚 [All docs](README.md)

The Pi and the laptop are joined by **one Ethernet cable**, with fixed addresses. No router and no internet are involved.

| Machine | Address | Notes |
| --- | --- | --- |
| 💻 Laptop | `10.0.0.2/24` | its wired port, for example `enp12s0` |
| 🍓 Raspberry Pi 4 (QNX 8.0, hostname `qnxpi`) | `10.0.0.1` | Ethernet port `genet0`; SSH login `qnxuser` / `qnxuser`; `qconn` on port 8000 |

**You need:** Raspberry Pi 4 (2, 4 or 8 GB), microSD card **16 GB or larger** (the image is about 12.5 GB), card reader, official 5.1 V / 3 A USB-C supply, Ethernet cable. A micro-HDMI cable, monitor and USB keyboard help a lot on the first boot.

> **🍓 Using a Raspberry Pi 5? Read this first.** These steps were written for the Pi 4. The differences:
>
> | | Pi 4 | Pi 5 |
> | --- | --- | --- |
> | Image | `rpi4.img` from the SDP | QNX Software Center → install `com.qnx.qnx800.quickstart.rpi5` → `qnx_sdp8.0_rpi5_quickstart_<date>.img`. In Imager pick **Device: Raspberry Pi 5** |
> | Power | 5.1 V / 3 A | **5.1 V / 5 A (27 W)** official supply; with less, USB and Ethernet can brown out under load |
> | Ethernet driver / name | `devs-genet` → `genet0` | `devs-cgem` (Cadence GEM, on the RP1 chip) → **probably `cgem0`**. Not confirmed in the docs: run `ifconfig -l` and use what it prints |
> | `/boot/network` | `IP_ADDR=` | The Quick Start docs show `IP=`. **Open the file on your card and keep the key names it already uses**, only change the value |
> | Temperature | | `cat /dev/thermal` (write it down for every measured run); fan control utility `fan-rpi5` |
>
> Every script in `tools/pi/` finds the interface by itself (`sh tools/pi/detect_if.sh`), so `genet0` vs `cgem0` only matters when you type commands by hand. Below, **`IFNAME`** means your interface name.

---

## 💿 Step 1 · Flash QNX onto the SD card

1. Put the card in the laptop's reader and open **Raspberry Pi Imager**.
2. **Device:** Raspberry Pi 4.
3. **Operating System:** scroll down → **Use custom** → pick `rpi4.img` from your SDP's `images/rpi4/rpi4/` folder ([02 · Laptop setup](02_laptop_setup.md), step 6).
4. **Storage:** your SD card. ⚠️ Check the size so you do not erase another drive.
5. **Next** → **No** to "Use OS customisation?" → **Yes** to erase. Wait for *write* and *verify*. Imager ejects the card.

## 🏷️ Step 2 · Give the Pi its fixed address

1. Take the card out and put it back in. Ubuntu mounts the small FAT **boot** partition (look in the Files app under `/media/<you>/`). Ignore the other partitions Ubuntu cannot read. **Never format them.**
2. Open the file named `network` (no extension) on that partition with Text Editor and make it say:
   ```
   HOSTNAME=qnxpi
   IP_ADDR=10.0.0.1
   ```
3. Save, then **eject** the card in Files and wait until it disappears.

Same thing from a terminal (no `sudo` needed):
```sh
lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINTS          # find the vfat partition of the card, e.g. sda1
udisksctl mount -b /dev/sda1                    # prints where it is mounted
printf 'HOSTNAME=qnxpi\nIP_ADDR=10.0.0.1\n' > /media/$USER/<label>/network
udisksctl unmount -b /dev/sda1 && udisksctl power-off -b /dev/sda
```

## 💻 Step 3 · Give the laptop's Ethernet port a fixed address

Plug the cable into the laptop first.
```sh
nmcli connection show                            # note the wired one, e.g. "Wired connection 1"
nmcli connection modify "Wired connection 1" ipv4.method manual ipv4.addresses 10.0.0.2/24 ipv4.gateway "" ipv4.dns ""
nmcli connection up "Wired connection 1"
ip -4 -br addr                                   # the wired port must show 10.0.0.2/24
```
(Add `sudo` in front if `nmcli` says "not authorized".) Wi-Fi can stay on for internet; only the wired port changes.

GUI instead: **Settings → Network → Wired → ⚙️ → IPv4 → Manual**, address `10.0.0.2`, netmask `255.255.255.0`, gateway empty → **Apply**, then switch Wired off and on.

🔙 Undo after the project: `nmcli connection modify "Wired connection 1" ipv4.method auto ipv4.addresses ""`

## 🔌 Step 4 · First boot

1. Put the card in the Pi. Connect the Ethernet cable. Connect HDMI (the port next to USB-C) and a keyboard if you have them.
2. Plug in power. The red LED lights. The first boot takes 1–2 minutes.
3. On the monitor, log in as `qnxuser` / `qnxuser` (`root` / `root` also exists).
4. Run `ifconfig -l` to see the interface names (Pi 4: `genet0`, Pi 5: probably `cgem0`), then `ifconfig IFNAME`. It must show `inet 10.0.0.1`.

## 🔗 Step 5 · Test the link from the laptop

```sh
ping -c 3 10.0.0.1                  # 3 replies = OK
ssh qnxuser@10.0.0.1                # type "yes" the first time; password qnxuser
cat /boot/network                   # on the Pi: must say IP_ADDR=10.0.0.1
exit
```
If `ssh` complains about a MAC / algorithm mismatch: `ssh -m hmac-sha2-256 qnxuser@10.0.0.1` (for scp: `scp -o MACs=hmac-sha2-256 ...`).

## 🩹 Step 6 · If the Pi did not take 10.0.0.1

The Pi applies the `network` file at boot. To fix it **for this boot only**, on the Pi as root:
```sh
ifconfig IFNAME 10.0.0.1/24            # IFNAME = genet0 (Pi 4) or cgem0 (Pi 5), see ifconfig -l
```
To fix it **for good**, over SSH (or on the Pi's keyboard):
```sh
sudo cp /boot/network /boot/network.bak
sudo sh -c 'printf "HOSTNAME=qnxpi\nIP_ADDR=10.0.0.1\n" > /boot/network'
sudo shutdown                       # reboots; wait 60 s, then ping again
```

## 🧭 Optional · Connect Momentics to the Pi

The image runs `qconn`, so Momentics can upload and start programs. See [07 · Momentics](07_momentics.md), step 3.

---

## ✔️ Check before moving on

- [ ] `ping -c 3 10.0.0.1` gets 3 replies.
- [ ] `ssh qnxuser@10.0.0.1` logs in.

---

➡️ **Next:** [06 · Run on the Pi](06_run_on_the_pi.md) (terminal) or [07 · Momentics](07_momentics.md) (IDE)
