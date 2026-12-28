# S22C — joint local session diagnostics

Independent tested parents:
- MASQUE S21D: `c19f99d51b3c1b80f5cc064c612288b87e363421`, [green CI](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52285988300).
- WireGuard S22B: `2e3a7ab8e5e8446915f99ffe5528c5a94a2a5496`, [green CI](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52287581498).

The two branches descend from `34584fef2dda5ffe47fed70f010de098761a2688`. The WireGuard additions have no overlapping file paths with the MASQUE changes. Integration is isolated to `experiment/s22c-session-diagnostics`; the original branches and main are retained unchanged.

## Acceptance criteria

- Both local diagnostic APIs compile in the same NF Core/libbox build.
- Run the existing authenticated loopback WireGuard and MASQUE fixtures, including packet exchange, reset/close, peer authentication, native recovery and local snapshot tests. These are separate fixtures, not a composed network path.
- The joint libbox test verifies that sampling one provider neither samples the other provider nor mutates its state. MASQUE published does not imply WireGuard established, and vice versa. Wrong-protocol tags are rejected without invoking another provider. Partial observations, retry and retired states remain explicit.
- Preserve the existing dependency pins and use the race detector.
- A green result proves local diagnostic compatibility and the tested local transport contracts only. It does not prove real service interoperability, public exit IP, network-path migration, or Handshake Detour. No production routing or external connection is added.

CI result: pending.
