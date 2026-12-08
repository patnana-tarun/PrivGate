# 🧠 01 · The ideas behind the project

⬅️ [Back to the main README](../README.md) · 📚 [All docs](README.md)

This page explains every idea the code uses, in plain words. No QNX knowledge is needed.

---

## 1. 📨 A packet is a letter inside three envelopes

Every packet that crosses a network is wrapped in **headers**, one per layer:

| Envelope | Real name | Size | What is written on it | Job |
| --- | --- | --- | --- | --- |
| ✉️ Outer | Ethernet header (Layer 2) | 14 bytes | MAC address of the sender and of the next device | Gets the packet across one cable or Wi-Fi hop |
| ✉️ Middle | IPv4 header (Layer 3) | 20–60 bytes | Sender and receiver IP address, a **checksum** (a seal) | Gets the packet across the internet |
| ✉️ Inner | TCP or UDP header (Layer 4) | 8–60 bytes | Port numbers: which program it is for (53 = DNS, 80 = web) | Delivers it to the right program |
| 📄 Letter | Payload | the rest | The actual data, for example a login form | What the user sent |

**Wireshark** records these packets into a `.pcap` file. Its *Packet Details* pane shows the three envelopes one under the other.

**Why strip them?** The headers say *who talked to whom*. A capture that is shared for analysis or training should not reveal that. The payload can hold *secrets*. So the server zeroes every header byte and masks the secrets.

---

## 2. 🧱 What QNX is, and why it matters here

QNX is a **real-time operating system** used in cars, medical devices and factories.
It is a **microkernel**: the kernel (`procnto`) does very little itself. Drivers, file systems and network stacks are normal programs.
Those programs talk to each other by **sending messages through the kernel**.
That is exactly what our client and server do, so the project uses QNX the way QNX itself works.

---

## 3. 📬 Message passing: Send, Receive, Reply

| Step | Call | Who | What happens |
| --- | --- | --- | --- |
| 1 | `name_attach("pkt_sanitizer")` | server | Registers a public name, like putting up a sign |
| 2 | `name_open("pkt_sanitizer")` | client | Finds the server by that name and opens a connection |
| 3 | `MsgReceive()` | server | Waits for a message (the server is *receive-blocked*) |
| 4 | `MsgSendv()` | client | Sends the job and waits for the answer (*reply-blocked*) |
| 5 | `MsgReply()` / `MsgReplyv()` | server | Answers; the client wakes up |

The kernel copies the data **straight from the client's memory into the server's**. No shared buffer, no extra locking.

⏱️ **Timeout:** if the server is not running, `name_open` fails. The client tries again every 0.5 s for **10 seconds**, then stops with `cannot connect to server`.

---

## 4. 🧩 IOV: sending three pieces as one message

An **IOV** (I/O vector) is a list of `(address, length)` pairs. The kernel sends all the pieces as **one message**, so the client does not have to copy them into one big buffer first.

![IOV layout of the SUBMIT request and RESULT reply, the 32-byte frame descriptor and the pulse value](images/msglayout.png)

- `iov[0]`: a small header (message type, frame count, selected packet).
- `iov[1]`: a table with one 32-byte entry per packet (where it starts, how long it is).
- `iov[2]`: all packet bytes packed together, **at least 64 KB** (a project rule), at most 1 MB.

A small capture is repeated until it reaches 64 KB. That is why `input.pcap` with 105 packets becomes 662 frames.

---

## 5. 🔔 Pulses: "your job is done"

A **pulse** is a tiny message (an 8-bit code + a 32-bit value) that **does not block** the sender.

1. The client creates its own channel and a pulse *event*, and registers it with the server (`MsgRegisterEvent`).
2. It sends the job. The server replies **at once** with a job number, so the client is free.
3. When the three threads finish, the server fires the event with `MsgDeliverEvent()`. The pulse value carries the job number and the reject count.
4. The client, waiting in `MsgReceivePulse()`, wakes up and sends a second message (`FETCH`) to collect the result.

This is the **asynchronous reply** requirement. The whole conversation, step by step:

![Sequence: name_open, MsgSendv SUBMIT, job id, 3 threads, shared memory update, pulse, FETCH, MsgReplyv RESULT, shared memory read, name_close](images/dataflow.png)

---

## 6. 🧵 Three threads, one per layer (a pipeline)

The server starts three POSIX threads for each job:

| Thread | Checks | Then |
| --- | --- | --- |
| L2 Ethernet | at least 14 bytes, EtherType = IPv4 | zeroes the 14-byte header |
| L3 IPv4 | version, header length, **checksum**, total length | zeroes the 20–60 byte header |
| L4 TCP/UDP | protocol is TCP or UDP, header length valid | zeroes the header and **masks the payload** |

![Flowchart of the three layer threads with their checks, reject paths and wake-ups](images/pipeline.png)

They work like an assembly line: while L4 handles frame 1, L3 handles frame 2 and L2 frame 3.

![Timing: L2, L3 and L4 working on three frames at once; a frame rejected at L3 is passed over by L4](images/timing.png)

- 🔒 A **mutex** protects the shared progress counters and the reject list.
- 💤 A **condition variable** lets each thread sleep until the layer before it has finished a frame, and wakes it with a broadcast.
- 🚫 A frame that fails a check is **rejected**: its bit is set in a 2,048-bit reject list, and everything after its headers is wiped (we never checked it for secrets, so none of it goes back).

---

## 7. 🗃️ Shared memory: reading without asking

The server also keeps **statistics** (clients, jobs, frames, rejects per layer, fields masked) in a POSIX shared-memory object `/pkt_sanitizer_stats` (on QNX: `/dev/shmem/pkt_sanitizer_stats`).

| Who | Calls | Does |
| --- | --- | --- |
| Server | `shm_open(O_CREAT)` + `ftruncate` + `mmap` | creates the object and updates it after every job |
| `pkt_monitor`, `pkt_client` | `shm_open` + `mmap` | read the numbers **directly**, without sending a message |

The structure holds its own **process-shared mutex** (`PTHREAD_PROCESS_SHARED`), so a reader never sees half-updated numbers.

**Why messages for packets but shared memory for statistics?** Packets go to one server and need an answer, so messages fit. Statistics are read often by many readers and need no answer, so shared memory fits.

---

## 8. 🕵️ What "sanitizing" means here

After its header is zeroed, the payload is searched for secrets. Each one is replaced by `*` of the same length, so packet sizes do not change:

- `password=`, `passwd=`, `pwd=`, `pass=` values (capital letters too), `cvv=` / `cvc=`
- the values of `Authorization:`, `Cookie:` and `Set-Cookie:` headers
- the user name of an e-mail address (`****@example.org`; also the `%40` form browsers send)
- card numbers of 13–19 digits (last 4 digits kept)

---

## 9. 📤 The two output files

The client writes two captures **next to the input file**:

| File | Headers | Payload | Use |
| --- | --- | --- | --- |
| `output_stripped.pcap` | all zeros, exactly as the server returned them | masked | Proof that the headers are gone. Wireshark cannot decode it |
| `output_masked.pcap` | original headers put back by the client | masked | Open it next to the input in Wireshark to see what was hidden |

Packet No. N in the input is packet No. N in both outputs.

---

➡️ **Next:** [examples/README.md](../examples/README.md), to see all of this on real captures.
