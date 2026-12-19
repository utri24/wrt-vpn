# wrt-linkmon: periodic uplink measurement on a router

One run appends one CSV row per target to `/root/linkmon/log.csv` (it stops by itself at about 1 MB):

- TCP connect time, 20 tries each, over the direct WAN: ya.ru, Selectel (Russia), Cloudflare, the
  the hub and the relay. `fail` counts attempts that did not connect within 3 s; a `max_ms` above 1000 means
  a retransmitted SYN.
- The first 2 MiB of a download, direct: Selectel (Russia) and Cloudflare.
- The same Cloudflare download through each path of the shell controller (its probe inbounds), if
  `/etc/wrt-priority.conf` exists.

About 9 MB of traffic and up to two minutes per run. It needs only `curl`.

Install: copy `wrt-linkmon` to `/usr/local/sbin/wrt-linkmon` (mode 755) and add a cron line, for
example `17 */2 * * * /usr/local/sbin/wrt-linkmon`. Remove: delete the cron line and the script.
Collect: `ssh <router> 'cat /root/linkmon/log.csv'`.

Columns: `epoch,target,kind,ok,fail,min_ms,med_ms,max_ms,bytes,seconds,mbit`.
