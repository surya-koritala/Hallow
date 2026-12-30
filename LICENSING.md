# License

| Part | License |
| :--- | :--- |
| Hallow: the router, every source, destination and rule, search, the web console and the Kubernetes operator | [GNU Affero General Public License v3](LICENSE) (`AGPL-3.0-only`). Open source, free for every company. |
| The leader (`hallow leader`), in [`src/enterprise`](src/enterprise): staged rollouts, roles, company sign-in, audit log, Git sync and leader failover | [Hallow Enterprise License](src/enterprise/LICENSE). Free up to US $100M in yearly revenue. Above that, a 90-day free trial, then a commercial license. |
| Settings, Helm chart, examples and documentation, in `deploy`, `examples` and `docs` | [Apache License 2.0](LICENSES/Apache-2.0.txt), so that you can copy them into your own projects. |

Copyright 2026 Surya Koritala

## Questions

**Can my company run it for free?** Yes, on as many machines as you like, whatever your revenue. You need a commercial license only for the leader, and only above $100M.

**What do we have to publish?** Nothing, if you run Hallow as it is. If you change its code, the people who get your version or use it over a network can ask you for its source, under the same license.

**Does the license reach our logs, settings or other programs?** No. It is about the code of Hallow. Your logs, rules and settings stay yours, and so do the programs that send logs to Hallow or get logs from it.

**We cannot use the AGPL, or we want Hallow inside a closed product.** You can get a commercial license for the router too. Write to suryakoritala1324@gmail.com.

**The programs you publish contain the leader. Is that a problem?** No. You use the enterprise code when you run `hallow leader`. If you do not, nothing changes for you.

**Can we build it without the enterprise code?** Yes. CI builds and tests this on every change:

```bash
cargo build --release --no-default-features --features hw-accel
```

**What about older versions?** They keep the license they were published with. `v0.29.0` stays under the Apache License 2.0 (its leader under the enterprise license), `v0.28.0` to `v0.28.4` under the license of that time, and versions before that under the Apache License 2.0.

## Additional permission

This is a permission under section 7 of the GNU Affero General Public License v3: you may combine Hallow with the code in `src/enterprise`, and copy, share and run the result. The license in `src/enterprise` applies to that code, and the GNU Affero General Public License v3 to everything else.
