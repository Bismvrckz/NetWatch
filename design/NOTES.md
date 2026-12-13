# Dashboard mockup → backend to-dos

The dashboard mockup (`design/mockup/index.html`) shows data the backend does not produce yet.
Do these when the dashboard is implemented (Direct2D, renderer released while the window is hidden).

1. **Keep the risk score.** `Classifier::classify` (`src/classify.rs`) computes `score` but returns only
   `(Verdict, Vec<String>)`. Return the score too and store it on `Connection`; the alert beams use it as depth (0–100).
2. **Remember seen destinations.** `PersistentState` only has `seen_processes`. Add seen remote hosts
   (per process) so first contact with a new destination can be flagged (blue "new destination" beams).
3. **Country code: decide.** There is no GeoIP. Either add an offline GeoIP database (adds ~5–60 MB on disk)
   or drop the country code from beam labels.
4. **Bytes per process per minute.** The ribbon needs a 60-minute ring buffer per process from
   `bytes_sent`/`bytes_recv`.
5. **Events per second per type.** The bottom chart needs counts per event type (TCP connect/accept,
   UDP, DNS, WFP 5156, process start) in 100 ms buckets for the last 60 s, plus events lost per second.
6. **UI text is English** (language switch on a future Settings page); `src/ui/window.rs` strings are still Indonesian.
