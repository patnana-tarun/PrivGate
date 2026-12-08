# 🖥️ 07 · Build, upload and run from the Momentics IDE

⬅️ [06 · Run on the Pi](06_run_on_the_pi.md) · 📚 [All docs](README.md)

This repository folder **is** a Momentics project (`.project` + `.cproject`), a C *Makefile project*. Momentics runs the same `Makefile` as the terminal, so there is only one copy of the code.
Momentics talks to the Pi through **qconn** on port **8000**. Network as in [05 · Raspberry Pi setup](05_raspberry_pi_setup.md): laptop `10.0.0.2`, Pi `10.0.0.1`.

---

## 📂 Step 1 · Import the project (one time)

1. Start Momentics (`~/qnx/qnxmomenticside/qde`) and pick any workspace.
2. **File → Import… → General → Existing Projects into Workspace → Next**.
3. **Select root directory → Browse…** → this repository folder → **OK**.
4. Tick `pkt_sanitizer` in the list.
5. ⚠️ Do **not** tick *Copy projects into workspace*: Momentics then works on the real folder.
6. **Finish**. `pkt_sanitizer` appears in the **Project Explorer**.

## 🔨 Step 2 · Build

1. Click `pkt_sanitizer`, then **Project → Build Project** (🔨).
2. The **Console** must show three `qcc -Vgcc_ntoaarch64le …` lines and `Build Finished. 0 errors, 0 warnings.`
3. Expand **Binaries**: `pkt_server`, `pkt_client`, `pkt_monitor`, each `[aarch64le]`. Missing? Right-click the project → **Refresh** (F5).

`build/` appears after the first build; **Project → Clean…** deletes it. You do not need to source `qnxsdp-env.sh`: the Makefile finds the SDP itself (or set `QNX_BASE` at its top).

💡 The code indexer uses the include path `${HOME}/qnx/qnx805/target/qnx/usr/include` from `.cproject`. If your SDP is elsewhere and the editor underlines QNX headers, fix it in **Project → Properties → C/C++ General → Paths and Symbols**. Building is not affected.

## 🔗 Step 3 · Connect to the Pi

1. **Window → Show View → Other… → QNX Targets → Target Navigator**.
2. Right-click → **New QNX Target Connection…** → host `10.0.0.1`, port `8000`, name `10.0.0.1` → **Finish**.
3. Expand it: a process list (`procnto`, `qconn`, `io-sock`, …) means it works. "Connection refused" = the Pi is still booting; wait 30 s.

## 📤 Step 4 · Copy the captures to the Pi

The client reads the `.pcap` **on the Pi**.
1. **Window → Show View → Other… → QNX Targets → Target File System Navigator**.
2. Expand **10.0.0.1 → /** → `tmp`.
3. Drag the input captures from `examples/*/` in the Project Explorer onto `/tmp`.

🔁 `/tmp` is emptied at every Pi reboot: **repeat this step after each reboot.** (Or from a terminal: see [06](06_run_on_the_pi.md), step 1.)

## ⚙️ Step 5 · Create the run configurations (one time)

**Run → Run Configurations…** → select **C/C++ QNX Application** → click **New launch configuration** (page with +).

| Name | C/C++ Application | Target | Program arguments |
| --- | --- | --- | --- |
| `pkt_server (Pi)` | `build/pkt_server` | tick `10.0.0.1` | *(empty)* |
| `pkt_client (Pi)` | `build/pkt_client` | tick `10.0.0.1` | `/tmp/input.pcap 7 3` |
| `pkt_monitor (Pi)` | `build/pkt_monitor` | tick `10.0.0.1` | *(empty)* |

For each: **Main** tab → Project `pkt_sanitizer`; **Common** tab → tick **Run** under *Display in favorites menu*; **Apply**.
More demos: right-click `pkt_client (Pi)` → **Duplicate**, change only the arguments (for example `pkt_client (masking)` = `/tmp/sample.pcap 2 0`).

## ▶️ Step 6 · Run

1. **Run ▶ → pkt_server (Pi)**. Momentics uploads it to the Pi and starts it. Console: `registered as "pkt_sanitizer", waiting for clients`.
2. Optional: **Run ▶ → pkt_monitor (Pi)**.
3. **Run ▶ → pkt_client (Pi)**. A second console opens with the output shown in [06](06_run_on_the_pi.md#what-it-prints-in-order).
4. **Switch consoles:** the small arrow next to the **Display Selected Console** (monitor icon). Tip: **Open Console → New Console View** and pin one to each program to see them side by side.
5. **Run again:** just run `pkt_client (Pi)` again; the server handles job 2.
6. **Stop:** select a console and click **Terminate** ■.

⏱️ **Timeout demo:** terminate the server, run only the client: 10 s of retries, then `ERROR: cannot connect to server`.

## 📥 Getting the output files

The client writes `output_stripped.pcap` and `output_masked.pcap` **next to the input capture on the Pi** (`/tmp/…` for `/tmp/input.pcap`). Momentics starts programs in `/`, which is why the outputs follow the input and not the working folder.
In the Target File System Navigator: right-click `/tmp` → **Refresh**, then drag `output_masked.pcap` into the project and open it in Wireshark.

---

➡️ **Next:** the code tour, starting with [common/README.md](../common/README.md), or the [08 · Demo script](08_demo_script.md)
