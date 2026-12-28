# License

| Part | License |
| :--- | :--- |
| Hallow: the router, every source, destination and rule, search, the web console and the Kubernetes operator | [Apache License 2.0](LICENSE). Open source, for every company. |
| The leader (`hallow leader`), in [`src/enterprise`](src/enterprise): staged rollouts, roles, company sign-in, audit log, Git sync and leader failover | [Hallow Enterprise License](src/enterprise/LICENSE). Free up to US $100M in yearly revenue. Above that, a 90-day free trial, then a commercial license. |

## Questions

**Our revenue is above $100M. Can we run the router?** Yes, on as many machines as you like, free. You need a commercial license only for the leader.

**The programs you publish contain the leader. Is that a problem?** No. You use the enterprise code when you run `hallow leader`. If you do not, nothing changes for you.

**Can we build it without the enterprise code?** Yes. CI builds and tests this on every change:

```bash
cargo build --release --no-default-features --features hw-accel
```

**What about older versions?** `v0.28.0` to `v0.28.4` stay under the license they were published with, and versions before that stay under the Apache License 2.0.

**How do we get a commercial license?** Write to suryakoritala1324@gmail.com.
