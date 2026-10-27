# Sparepact: A Tool, Not a Weapon

> Draft v0.1 (2026-09-28). This is our public position on how the network can be misused and what we do about it. It will be reviewed by a lawyer before public beta.

## What this network is

A place to **back up your own files**. Your files are encrypted on your own device, split into pieces, and stored on other people's computers. In return, your computer stores pieces for them.

## What it deliberately isn't

We made choices that make this network **bad for spreading anything**, including illegal content:

- **No sharing.** There are no share links, no public folders, and no way to browse what's stored. You can only download your own files.
- **Download limits.** Each account can download up to 1.5× what it stores in any 30 days (at least 5 GB). That's enough to restore everything, with room for retries. Repairing your backups doesn't count, and your backups keep running when you reach the limit. It isn't enough to hand out an account's login as a distribution channel.
- **Device limits.** Each account has a small number of devices, and a new device has to be approved from one you already have. Removing a device and adding a new one doesn't reset anything: penalties, uptime and how long you've been donating belong to the account.
- **Accountable accounts.** Every account has a verified email address.

## We can't see your files, and that cuts both ways

Your files are encrypted before they leave your device, with a key only you hold. We can't read them. Nor can the people whose computers store the pieces.

That protects ordinary people's privacy, which is the whole point. It also means we **cannot scan what people store**. We won't pretend otherwise. No end-to-end encrypted service can do both, and we have chosen privacy. We haven't done that by ignoring the risk. We've done it by designing the network so it's close to useless for distributing material, and by keeping the ability to act when the law requires it.

We compare it to a lock and a safe. A safe keeps your valuables secure. Someone could put something illegal in one. That doesn't make safes bad, and it doesn't make the safe-maker responsible for what goes inside. It does oblige the maker not to sell safes as a way to hide crimes, and to cooperate when the law comes knocking. We hold ourselves to the same standard.

## When the law asks

We act on **valid legal orders**. When we receive one:

| We can hand over | We can't hand over | We can do |
|---|---|---|
| The account's email address | The contents of any file, because they're encrypted and we never have the key | Suspend the account |
| Payment records (paid accounts) | | Delete all of the account's stored data from the network |
| The account's list of devices | | |
| IP addresses from the last 30 days (we don't keep them longer) | | |

If someone reports an account to us, we can't judge the report ourselves, because we can't see the content. We pass it on to the relevant authorities and act if they tell us to. That also protects users from people trying to get their accounts shut down through false reports.

**Every year we publish a transparency report** with the number of requests we received and what we did about them.

## If you donate space

Thank you. The network runs on people like you. Here is what donating means:

- Your computer stores **encrypted pieces of other people's backups**. Each piece is a scrambled fragment of part of a file. You can't open it, you can't choose what you get, and no single piece is usable on its own.
- You never view or share anyone else's files, and you can never restore them.
- **Repair duty (trusted donors only, on unless you turn it off):** if someone's pieces go missing and their own devices have been away for a day, a trusted donor's device may be asked to rebuild them. It briefly holds encrypted pieces of their backup (never the key), rebuilds the missing ones, sends them to other donors, then deletes what it fetched. It can't read anything. For that one job it learns the block's ID, its size and which devices hold its pieces, nothing about the files. It uses some bandwidth (roughly 70–100 MB per job) and the work is recorded for credit. Turn it off with `sparepact-agent repair-duty off`.
- **Be aware:** if a law enforcement investigation involved data on the network, devices that store pieces could in principle be examined or seized, even though donors have done nothing wrong. We think this is unlikely, and we'll be open with donors about any request that affects them, as far as the law allows. We'd rather tell you than have you find out later.
- You can stop at any time. Use **"Leave properly"** and your pieces are moved elsewhere before you go.

## What's not allowed

Using the network to store illegal material, attempting to get around the sharing and download limits, sharing accounts, and interfering with other people's devices or data. Accounts that do so will be suspended and, where the law requires, reported.

## Why we're telling you all this

Because a network built on trust has to start with honesty. We believe private backup is something everyone deserves, and we'd rather explain our choices openly than hope nobody asks.

Questions or concerns: *(contact to be added)*
