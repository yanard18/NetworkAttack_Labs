

# Lab Environment

## Lab Overview

![kaminsky_lab_overview](media/kaminsky_lab_overview_diagram.png)

## Cheatsheet

### Lab Setup

```bash
sudo apt update
sudo apt install docker.io docker-compose unzip wireshark

mkdir ~/seed-dns-remote && cd ~/seed-dns-remote
wget https://seedsecuritylabs.org/Labs_20.04/Files/DNS_Remote/Labsetup.zip
unzip Labsetup.zip
cd Labsetup

docker-compose build
docker-compose up -d
```

### Commands

```bash
sudo docker exec -it seed-attacker bash
```

Reading DNS cache from resolver
```bash
# dump the cache
sudo docker exec local-dns-server-10.9.0.53 rndc dumpdb -cache

# read
sudo docker exec local-dns-server-10.9.0.53 cat /var/cache/bind/dump.db | grep example.com

# clear the cache
sudo docker exec local-dns-server-10.9.0.53 rndc flush
```



# Notes


## Using Multiple Source IP

example.com uses Cloudflare, which operates multiple authoritative nameservers with many different IP addresses (e.g., 108.162.192.162, 172.64.32.162, etc.)

`example.com`s NS is the ns.cloudflare.com, so query the IPs for the nameservers first. Those servers will reply to the DNS resolver, and those IPs are the ones that we need to **spoof**.

```bash
dig @8.8.8.8 hera.ns.cloudflare.com A +short
dig @8.8.8.8 elliott.ns.cloudflare.com A +short
```

## NS Overwrite

1. In normal behaviour `example.com` already cached the Authorative Server (NS record) for it which is `hera.ns.cloudflare.com`.

2. Attacker sends an non-existent domain `abcde.example.com`. Since this domain not cached yet, the new race starts. Attacker put additional Authority Section information to this reply accepted by the DNS Resolver, it will overwrite the NS sectip for `example.com` which is ns.attacker32.com in our example.

3. Then why valid reply


```bash

```

## Analyzing Normal Behaviour

1. Run wireshark to capture `br-` traffic
2. Perform a standard dns query

From attacker machine run:
```bash
dig @10.9.0.53 abc.example.com
```

Wireshark capture:
![dns_query_wireshark_capture](media/kaminsky_image.png)

Realize that DNS Resolver query order is:
1. Atacker -> Resolver
2. Resolver -> Authorative DNS Server
3. Authorative DNS Server -> Resolver
4. Resolver -> Attacker

As seen running the same dns query, do not result DNS resolver to query Authorative Server, because `abc.example.com` cached inside the resolver.

![dns_query_cached_wireshark_capture](media/kaminsky_image-1.png)

## What is Cached


![uncached_dig_result](media/kaminsky_image-2.png)

As seen, query time is 891 msec for a uncached query.

![half_cached_dig_result](media/kaminsky_image-3.png)

However for different subnet query time is 11 msec. This is because, DNS resolver already knows the authorative server for the `example.com`, and it do not need to again ask to root and tld dns servers. So caching happens on all parts of dns resolvment.

## Src Port and TXID Numbers




## Resources

https://seedsecuritylabs.org/Labs_20.04/Networking/DNS/DNS_Remote/
https://seedsecuritylabs.org/Labs_20.04/Files/DNS_Remote/DNS_Remote.pdf