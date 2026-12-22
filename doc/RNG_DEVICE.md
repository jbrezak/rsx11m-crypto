# RN0 entropy device

RN0 is a loadable RSX-11M-Plus program-transfer device. Its per-unit UCB
extension holds a hidden 64-byte ChaCha state, harvest snapshots and
counters, request bookkeeping, and a separate 32-byte staging buffer.
The SCB owns the Executive fork block. See the
[data base](../rndrv/rndat.mac) and [driver](../rndrv/rndrv.mac).

- `IO.RVB` copies the current staging block to the caller, up to 32
  bytes, then refreshes the block at fork level before completing the
  request. Until the unit is seeded it fails with `IE.DNR` and transfers
  nothing.
- `IO.WVB` stages up to 32 caller bytes for absorption. The fork
  absorbs the write, harvests time and process-accounting data, and
  advances the ChaCha-conditioned pool before completing the request.
  It is accepted only from a privileged task or a task whose TI: is
  privileged; others get `IE.PRI` and nothing is absorbed.
- Check IOSB status and the actual byte count. Transfer lengths must be
  positive. The initiator owns one packet per unit until the fork
  completes it. Cancelled requests complete with `IE.ABO`.

Each request permutes the pool, stages the first 32 bytes for the next read,
overwrites those bytes of the pool with a constant and zeros, and permutes
again. The permutation is invertible, so this erasure is what prevents the
pool from revealing output already delivered. The staged 32 bytes, not yet
delivered, remain in the unit block. `test/tstrnc.mac` checks this step
against `tools/rncond_model.py`.

Timing and accounting inputs carry no assigned entropy credit. Supply
externally generated seed material when provisioning the system.

## Seeding and trust

A privileged write of 32 bytes that is not cancelled marks the unit
seeded (`UF.SED`). Longer requests are clamped to 32 bytes and count.
Shorter writes are absorbed but do not count. The driver does not
examine the contents: privileged callers are responsible for seed
quality.

`UF.SED` is held in the UCB with the pool. Both survive a driver unload
and reload, because `UNL` leaves the loadable data base in place. A
reboot clears them.

A cancelled write that already owns the fork block is still absorbed,
but completes with `IE.ABO` and does not seed the unit.

## Installation and lifecycle

Follow the [installation sequence](../README.md#rn0-entropy-device-installation) or
the serialized [test setup](../test/loadrn.cmd). Load the vectored driver
into GEN and bring RN0 online before running consumers. The DBG map must
place executable psects before the final `RNDATA` psect and place
`$RNEND` after all driver routines at the end of the image. Stop
consumers and finish outstanding work before taking the device offline
or unloading it.

## Seed persistence

[The utility](../rndrv/rngcli.mac) accepts `RNG SAVE [filespec]`,
`RNG RESTORE [filespec]` and `RNG IMPORT filespec`. The SAVE and RESTORE
default is `SY:[1,54]RNGSEED.DAT`.

SAVE reads 32 bytes from RN0 and rewrites the single fixed-length record
of an existing seed file in place, keeping its version and protection.
It creates a protected Files-11 file when there is none, and a new
version when the latest one is not a seed file. The in-place write
leaves no earlier copy to fall back on. RESTORE requires one exact 32-byte
record followed by EOF, absorbs it through `IO.WVB`, and checks that
the next export differs from the file.

IMPORT reads a text file holding exactly 64 hex digits, in either case,
with optional ASCII whitespace across records. It validates the whole
file before absorbing the 32 bytes the same way as RESTORE. It erases
each record in the FCS block buffer as it is decoded. All three
operations clear their seed buffers on exit. See the
[installation steps](../README.md#rn0-entropy-device-installation).

`rngcli.mac` parses commands and reports results. The operations are in
[rngsav.mac](../rndrv/rngsav.mac), [rngrst.mac](../rndrv/rngrst.mac) and
[rngimp.mac](../rndrv/rngimp.mac), over shared
[RN0 transfer](../rndrv/rngio.mac), [absorb](../rndrv/rngabs.mac) and
[seed file](../rndrv/rngfil.mac) routines. They keep no static data: the
caller passes the context defined in [rngcli.inc](../rndrv/rngcli.inc).

RESTORE and IMPORT write to RN0, so they need a privileged caller.
SAVE fails until the unit is seeded.

The site owns startup and shutdown scheduling. The supplied
[startup procedure](../test/rnstartup.cmd) checks that the driver, seed,
and utility are present, calls RESTORE and, only if that succeeds, SAVE,
then purges old seed-file versions from the library disk. The
[shutdown procedure](../test/rnshutup.cmd) checks for the driver and
utility and calls SAVE. Run startup after the device is online and
before consumers start, and run shutdown after consumers stop and before
driver unload.

## Library consumers and tests

[`RNGET`](../src/rngcore.mac) takes a zero-initialized `RNGCSZ` context,
an output pointer and length, an RN LUN in R3, and a QIO event flag in
R4. [The mixer](../src/rngmix.mac) checks the directive, the IOSB and the
byte count, and has no fallback source. On failure, including a LUN of
zero or an unseeded unit, `RNGET` returns carry set, writes nothing and
leaves the context uninitialized. Callers must test carry. This applies
to `CRYPTO.OLB` and to the CRP supervisor libraries, which were rebuilt
with it on 2026-12-21.

The [build model](../rsx11m.build.json) covers harvesting, driver
conditioning, RNG output, the SAVE/RESTORE/IMPORT commands and the
IMPORT parser. Serialize these
tests with RN lifecycle operations. The driver test reads before it
writes, so the unit must already be seeded.
