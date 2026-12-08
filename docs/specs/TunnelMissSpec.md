# Real tunnel miss and slow ramp-up

Date: 2026-12-06, updated 2026-12-08. Modules: CoverTrace and Gate. Status: Designed. Captures come from #185.

## Problem

- **Hex names.** The Gate raises no Alert on the real `dnscat2` capture (`data/MANIFEST.md`). CoverTrace scored it 0.54 and the Gate needs 0.7. CoverTrace maps mean first-label entropy to a score with `0.5 + 0.5 * (entropy - limit) / 1.5`. Hex names cannot exceed 4.0 bits, so at the static limit of 3.5 they cannot score above about 0.667.
- **Slow ramp-up.** CoverTrace learns its entropy limit from unflagged traffic. A tunnel that starts slowly may raise that limit before it is flagged. This has not been measured.

## Pass rule

Fixed before any test capture is replayed.

- Every held-out **fast** tunnel run raises an Alert.
- No benign capture raises an Alert, in either set.
- The crafted demo pcap still raises 1 Alert; the single-signal control and the hard benign demo pcap raise 0.
- Slow runs are reported, hit or miss. They are not required to pass.

## Capture split

| Capture | Tune | Test |
|---|---|---|
| Fast and slow pairs, each tool | first run | second run |
| Ramp-up | `iodine` | `dnscat2` |
| New benign captures | one | the other two or more |
| Existing `dnscat2` and benign captures | yes (already studied) | no |

"First run" means the earlier one by capture time. The split is by whole capture.

The test captures are replayed once and the result is reported as it is. If anything is tuned afterwards, the report says those captures are no longer a clean test.

## Design: Gate score bars

- A FlowSight Detection counts at 0.6 or more. A CoverTrace Detection needs 0.7 (ADR 0003 addendum).
- Both bars are settings.
- Reason and cost are in the ADR. FlowSight is a weak second signal and the report says so.

## Design: hex names

- When the labels in a window are hex, long and mostly different from each other, score their entropy against the 4.0 bit maximum for hex.
- All other names are scored as today.
- Open until tuning: minimum label length, minimum share of different labels, and the score mapping. These come from the tuning captures only and live in `covertrace/settings.toml`.
- The learned limit can move. The hex rule must be tested with a learned limit as well as the static one.

## Design: slow ramp-up

Measure first. Replay the tuning ramp capture and record the learned limit over time and whether the tunnel is flagged. Change the Baseline only if the limit rises enough to hide the tunnel. The change is designed after the measurement.

## What does not change

- The CoverTrace bar stays 0.7 and an Alert still needs both detectors.
- No `contracts/` change.
- FlowSight scoring is not changed.

## Tests

- A crafted pcap with hex names that meets the three conditions scores 0.7 or more.
- Hex names that are short, or repeated, score as today.
- The existing CoverTrace, pipeline and demo tests still pass.
- Real captures are evaluated, not used in unit tests.

## Tickets, in order

0. Gate score bars.
1. Record the capture split in the manifest when #185 lands, before any replay of a test capture.
2. Measure the ramp-up on the tuning capture.
3. Hex name scoring, tuned on the tuning set.
4. Ramp-up fix, only if ticket 2 shows the need.
5. One run on the test set and report the result.

## Note on clean testing

Issue #185 asked for a replay of every capture, so the manifest already shows results for the test tunnel captures. The Gate bar above was chosen from tuning captures only. The report states that the test results were visible.
