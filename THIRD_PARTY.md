# Third-party notices

PrivGate itself is MIT licensed, see [LICENSE](LICENSE). This page lists everything else it uses, with its licence and how it is used. Nothing listed here as "not redistributed" is committed to this repository.

## Used now

| Item | Licence | How it is used | In the repository? |
| --- | --- | --- | --- |
| scikit-learn | BSD-3-Clause | Trains the secret detector (`tools/ml/train_detector.py`: logistic regression, plus the gradient-boosting, decision-tree and metric helpers used for model comparison). Training time only | No. The result is `tools/ml/model.json` and the generated C file `common/pg_model_gen.c`, which contain our own trained numbers |
| NumPy | BSD-3-Clause | Training and evaluation scripts (`tools/ml/`). Training time only | No |
| Matplotlib | Matplotlib licence (PSF-based, BSD-compatible) | Plots from `tools/plot_results.py`. Plot time only | No |
| Archivo typeface (Omnibus-Type) | SIL Open Font License 1.1 | Text and numbers on the dashboard, served from `privgw_web/www/fonts/archivo-var.woff2` (Google Fonts Latin subset, variable width and weight) | Yes, with its licence text `privgw_web/www/fonts/OFL-Archivo.txt` |
| Fragment Mono typeface (Wei Huang) | SIL Open Font License 1.1 | Payload bytes and addresses on the dashboard, served from `privgw_web/www/fonts/fragment-mono.woff2` (Google Fonts Latin subset) | Yes, with its licence text `privgw_web/www/fonts/OFL-FragmentMono.txt` |
| Letter-pair table from the system word list | Public-domain and permissive word lists (SCOWL); see below | Builds the letter-pair cost table behind two model features (`bigram_cost`, `word_frac`) with `tools/ml/make_bigram_table.py` | Only the derived table of pair counts, not the words |
| Samsung CredData | Apache-2.0 (repository `LICENSE`) | **Evaluation only**: `tools/ml/eval_public.py` clones it into `tools/ml/data_ext/`, scores labelled values and writes aggregate numbers to `results/ml/public_creddata.json`. Never trained on | Not redistributed. `data_ext/` is in `.gitignore`. CredData is source code, not network traffic, so the result is an out-of-domain test |
| Kokoro-82M text-to-speech model (hexgrad) with the `kokoro-onnx` runtime | Apache-2.0 (model weights and voices); MIT (`kokoro-onnx`) | Generated the English voice-over of the demo video, offline on a laptop. Video production only | No. Only the rendered narration inside the [demo video](https://youtu.be/fqCFrf1GM4M) |
| Amrita Vishwa Vidyapeetham logo | Trademark of Amrita Vishwa Vidyapeetham; not covered by the MIT licence | Shown on the demo video's title and conclusion cards and in `docs/images/video-thumbnail.jpg` to name the team's university. Taken from the logo file on the university's Wikipedia page, in its own colours | Only inside the rendered video and thumbnail; no separate logo file |
| QNX Software Development Platform 8.0 | QNX non-commercial licence (QNX Everywhere) | Compiler (`qcc`), libraries, the QNX 8.0 target image for the Raspberry Pi | Not redistributed. Each builder needs their own free myQNX account and licence. PrivGate is a hackathon prototype, not a commercial product |
| Base project, "QNX Packet Sanitizer" | Written by a member of this team; the team's licence for the whole repository is MIT, agreed in writing by the base project's owner | `pkt_server/`, `pkt_client/`, `pkt_monitor/`, `common/pkt_layers.c`, `common/pkt_stats.c`, `demo_web/`, `demo_store/`, `examples/`, `docs/batch/`. Existed before 2 Nov 2026; see the table in the [README](README.md) | Yes |

### The word list

`tools/ml/make_bigram_table.py` reads `/usr/share/dict/words`, which on the development laptop is provided by the Debian/Ubuntu package `wamerican` (American English word list from SCOWL). Its copyright file (`/usr/share/doc/wamerican/copyright`) states: copyright 2000-2011 Kevin Atkinson and others; permission to use, copy, modify, distribute and sell the word lists and the output created from them for any purpose is granted without fee, provided the copyright notice and permission notice appear in all copies; parts (the MWords package) are in the public domain. Our table holds only aggregate letter-pair statistics derived from that list, and we reproduce the notice here to satisfy that condition:

> Copyright 2000-2011 by Kevin Atkinson. Permission to use, copy, modify, distribute and sell these word lists, the associated scripts, the output created from the scripts, and its documentation for any purpose is hereby granted without fee, provided that the above copyright notice appears in all copies and that both that copyright notice and this permission notice appear in supporting documentation. Kevin Atkinson makes no representations about the suitability of this array for any purpose. It is provided "as is" without express or implied warranty.

The full list of contributors and their notices is in the `wamerican` package's copyright file. Someone who rebuilds the table on another system gets that system's word list; check its licence.

### m2cgen

`m2cgen` (MIT) is installed in the development virtual environment but is **not** used by the shipped export: the logistic regression is written to C directly, so no tree and no m2cgen output is in the repository.

## Planned, not yet used

| Item | Licence | Planned use |
| --- | --- | --- |
| MQTTset (MQTT traffic from a simulated smart building, Sensors 2020) | Check the dataset page before use | Replay through the pipeline to check for crashes, false masking and throughput. Not downloaded, not used |
| HCRL Automotive Ethernet Intrusion Dataset | Check the dataset page before use | Same purpose, with in-vehicle Ethernet captures. Not downloaded, not used |
| SecretBench (MSR 2023) | Check the dataset page before use | Out-of-domain evaluation of the model, labelled values only. Not downloaded, not used |

If any of these is used before submission, this table is updated with the exact licence and what was done. None of them will be copied into the repository.

## Synthetic data

Every capture, manifest and canary in the repository is generated by our own scripts (`tools/gen_canary_pcaps.py`, `tests/gen_datasets.py`, `tools/vehicle_sim.py`). Names, VIN maker codes (`ZQX`, `PGV`, `NWF`), e-mail domains (`example.com`) and card numbers are invented or test-range values. The one real capture in `examples/01_real_capture_dns/` holds only DNS look-ups and connection set-ups from a lab laptop.
