# HTTP Desync Labs

Six self-contained, locally reproducible HTTP request-smuggling / desync labs. Every lab prints a `PASS` line for control, exploit and fixed behaviour; the umbrella runner asserts all of them.

```
node run-variants.mjs      # 19 assertions: TE.CL, CL.TE, H2.CL, H2.TE, queue poisoning, H2 CRLF
```

| Lab | File | Technique | Upstream reference |
|---|---|---|---|
| v1 | `run.mjs` | TE.CL (5-byte chunk) | PortSwigger, CL.TE/TE.CL |
| v1/v2 | `run-variants.mjs` | TE.CL 10-byte chunk, CL.TE chunk extension | James Kettle, HTTP Desync Attacks |
| v3 | `h2cl_lab.py` | H2.CL downgrade | PortSwigger, HTTP/2 research |
| v4 | `h2te_lab.py` | H2.TE downgrade | PortSwigger, HTTP/2 research |
| v5 | `queue_poison.py` | Response queue poisoning | James Kettle, HTTP Desync Attacks |
| v6 | `h2crlf_lab.py` | H2 header value CRLF injection | RFC 9113 §8.2 field validation |

## Design notes

- Front-ends are hyper-h2 state machines with deliberately narrow patches; back-ends are toy HTTP/1.1 parsers that model one specific disagreement. Each `fixed` mode demonstrates one mitigation.
- These are models, not product reproductions. Whether a given nginx / Envoy / HAProxy / cloud LB version is vulnerable still needs version-level testing in an authorised environment.
- No external network access and no third-party targets.

## Related write-ups

- `docs/2026-12-10-h2te-lab.md`
- `docs/2026-12-10-queue-poison-lab.md`
- `docs/2026-12-10-h2crlf-lab.md`

## Licence

MIT
