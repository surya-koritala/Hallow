# How much less a log tool gets

Log tools charge for each gigabyte they take in. This test sends public logs of real systems through Hallow, with
`only_new = true` and nothing else set, and counts what the log tool would still get.

| Logs | Logs | Taken in | Sent to the log tool | Less |
| :--- | ---: | ---: | ---: | ---: |
| Network of a security contest, 29 days | 31,899,044 | 27.8 GB | 0.95 GB | **96.6%** |
| Its day with an attack on a website | 1,321,473 | 1.31 GB | 0.06 GB | 95.3% |
| Its day with ransomware | 2,043,151 | 1.55 GB | 0.04 GB | 97.3% |
| A normal day | 1,159,716 | 0.99 GB | 0.03 GB | 96.5% |
| Thunderbird supercomputer, 14 days | 7,984,733 | 1.10 GB | 0.03 GB | **97.2%** |

Hallow kept every log in its full copy, at 9% of the size of the network logs and 15% of that of the supercomputer.

## Is what matters still there?

**The attacks.** We looked for 22 traces of the two attacks: who scanned the website, the first password that was tried and the one that worked, the program that was uploaded and its MD5, the first bad address, the ransomware alerts and so on. 21 of them reached the log tool. One did not, the name of a USB stick in the Windows registry. All 22 are in the full copy, with every log.

**The problems.** The operators of the supercomputer marked the logs that told of a problem, of 15 kinds. All 15 reached the log tool.

A search that counts logs gets lower numbers in the log tool. The 10th, 100th and 1,000th log of a kind say how many there were, and the full copy has them all.

## What that does to a bill

A log tool with one flat price for each gigabyte costs 96.6% less with the logs of the 29 days, as it gets 96.6% less data. The storage and machines for Hallow come on top: about $10,600 a year for 1 TB a day.

With a yearly contract by the gigabytes a day, each gigabyte costs more when you send less:

| Logs a day | List price a year | With Hallow: log tool | storage and machines | Together | Less |
| :--- | ---: | ---: | ---: | ---: | ---: |
| 1 TB | $822,250 | $63,250 | $10,613 | $73,863 | 91% |
| 5 TB | $3,823,750 | $172,533 | $47,984 | $220,517 | 94% |

- **The price** is the public list price of a leading cloud log tool that charges by the gigabytes a day, for one year (a reseller's list for the UK public sector, January 2026, in dollars): $822.25 for each at 1,000 GB, $764.75 at 5,000, $1,012 at 100 to 199, and $1,265 at 50 to 99, which is also the smallest contract. Large customers pay less than the list, before and after.
- **Storage** is Amazon S3 at $0.023 a gigabyte a month, with every log kept for a year. **Machines** are two `c7g.large` at $0.0725 an hour each.
- We assume that your logs are like those of the 29 days. Yours will differ: try it with your own.

## Where the logs come from

- **Boss of the SOC v1** (public domain, [github.com/splunk/botsv1](https://github.com/splunk/botsv1)): everything that the firewall, the Windows servers, the network monitors and the web server of one network logged in August 2016. The network was built for a security contest: its logs are real, and the attacks were made for the contest.
- **Thunderbird** ([usenix.org/cfdr-data](https://www.usenix.org/cfdr-data), HPC4): the system logs of a supercomputer in use at Sandia National Laboratories. We thank Jon Stearley and Adam Oliner for collecting the data and making it public.

## Run it yourself

You need Linux, Python 3.9 or later, `pigz`, `zstd`, about 10 GB of disk, and `pip install orjson pyarrow`.

```bash
./savings.py get 2016-08-17                     # one normal day, about 7 GB to download the first time
./savings.py run /usr/local/bin/hallow 2016-08-17
```

The logs come in the order and with the gaps they had, 600 times as fast. One day takes 144 seconds. The time after
which Hallow takes a log for new again (`quiet_after`, 10 minutes) is made as much shorter, so the result is that of a
real day.
