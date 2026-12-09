#!/bin/sh
# can_down.sh - stop what can_up.sh started (CAN dashboard, supervisor, privgw).
# privgw puts both MCP2515 chips back into configuration mode on exit, so the
# HAT goes quiet on the bus.
here=$(cd "$(dirname "$0")/../.." && pwd)
RUN=${RUN:-$here/results/run_can} sh "$here/tools/pi/demo_down.sh"
