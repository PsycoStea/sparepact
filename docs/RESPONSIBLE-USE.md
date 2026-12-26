# Sparepact: A Tool, Not a Weapon

> Draft v0.1 (2026-09-28; updated 2026-12-26 to say what the alpha does today). This is our public position on how the network can be misused and what we do about it. It will be reviewed by a lawyer before public beta.

## What this network is

A place to **back up your own files**. Your files are encrypted on your own device, split into pieces, and stored on other people's computers. In return, your computer stores pieces for them.

## What it deliberately isn't

We made choices that make this network **bad for spreading anything**, including illegal content:

- **No sharing.** There are no share links, no public folders, and no way to browse what's stored. You can only download your own files.
- **Download limits.** Each account can download up to 1.5× what it stores in any 30 days (at least 5 GB). That's enough to restore everything, with room for retries. Repairing your backups doesn't count, and your backups keep running when you reach the limit. It isn't enough to hand out an account's login as a distribution channel.
  - *For now this limit, and the one on how much you can back up for what you share, are switched off: only our own test devices are on the network. Both go on before anyone is invited.*
- **Device limits.** Each account has a small number of devices that back up (3 to 5, depending on its standing), and a new device has to be approved from one you already have. Removing a device and adding a new one doesn't reset anything: penalties, uptime and how long you've been donating belong to the account.
- **Accountable accounts.** During the alpha, sign-up is by invite only. You can confirm your email address with a six-digit code we send you. That is optional for now. Before we open to the public, new backups will need a confirmed address.

## We can't see your files, and that cuts both ways

Your files are encrypted before they leave your device, with a key only you hold. We can't read them. Nor can the people whose computers store the pieces.

That protects ordinary people's privacy, which is the whole point. It also means we **cannot scan what people store**. We won't pretend otherwise. No end-to-end encrypted service can do both, and we have chosen privacy. We haven't done that by ignoring the risk. We've done it by designing the network so it's close to useless for distributing material, and by keeping the ability to act when the law requires it.

We compare it to a lock and a safe. A safe keeps your valuables secure. Someone could put something illegal in one. That doesn't make safes bad, and it doesn't make the safe-maker responsible for what goes inside. It does oblige the maker not to sell safes as a way to hide crimes, and to cooperate when the law comes knocking. We hold ourselves to the same standard.

## When the law asks

We act on **valid legal orders**. When we receive one:

| We can hand over | We can't hand over | We can do |
|---|---|---|
| The account's email address | The contents of any file, because they're encrypted and we never have the key | Suspend the account |
| | | Delete all of the account's stored data from the network |
| The account's list of devices | | |
| How much the account stored and how many devices it had, one figure a day. It's deleted with the account, and copies in our database backups are normally gone within 35 days. | | |
| The IP address each of the account's devices last connected from. We keep only the latest one per device, removed devices included; it's deleted with the account, and copies in our database backups are normally gone within 35 days. Our servers don't log users' addresses (Cloudflare, which carries the traffic, handles them under its own policy). | | |

If someone reports an account to us, we can't judge the report ourselves, because we can't see the content. We pass it on to the relevant authorities and act if they tell us to. That also protects users from people trying to get their accounts shut down through false reports.

**Every year we publish a transparency report** with the number of requests we received and what we did about them.

## If you donate space

Thank you. The network runs on people like you. Here is what donating means:

- Your computer stores **encrypted pieces of other people's backups**. Each piece is a scrambled fragment of part of a file. You can't open it, you can't choose what you get, and no single piece is usable on its own.
- You never view or share anyone else's files, and you can never restore them.
- **Repair duty (trusted donors only, on unless you turn it off):** if someone's pieces go missing and the devices that back up their files have been away for a day, a trusted donor's device may be asked to rebuild them. It briefly holds encrypted pieces of their backup (never the key), rebuilds the missing ones, sends them to other donors, then deletes what it fetched. It can't read anything. For that one job it learns the block's ID, its size and which devices hold its pieces, nothing about the files. It uses some bandwidth (roughly 70–100 MB per job). The work is recorded; credit for it comes later. Turn it off on the app's Donating page, or with `sparepact-agent repair-duty off`.
- **Be aware:** if a law enforcement investigation involved data on the network, devices that store pieces could in principle be examined or seized, even though donors have done nothing wrong. We think this is unlikely, and we'll be open with donors about any request that affects them, as far as the law allows. We'd rather tell you than have you find out later.
- You can stop at any time. Use **"Leave properly"** and your pieces are moved elsewhere before you go.
- **If your device is removed, or its account is deleted,** Sparepact on that device deletes the pieces it stores for others, gives the space back, and then uninstalls itself, without asking. A device is removed by another device of the account, by us, or for losing other people's data. When the account is deleted, it also deletes the account's keys and settings on the device; after a plain removal they stay, because the account still exists. It only does this on an instruction signed by Sparepact's server, which the part that uninstalls checks itself, and it never touches your own files. This applies to Sparepact installed with our installer for Windows, macOS or Debian/Ubuntu (from version 0.2.44); if someone else on the same computer also uses Sparepact, only your part is removed. A copy you set up by hand, or a Docker container, stops and tells you how to remove it.
- **What we can do to a device from our side,** each shown to you in the app with the reason and, where it has one, the end date:
  - pause its donating (it keeps the pieces it has and keeps serving them, so nobody's backups get weaker) or its new backups (restores carry on), for a set number of days or, once every device of the account runs 0.2.44 or later, until we lift it;
  - ask it to update now, unless you set updates to "notify";
  - limit its upload and download speed, never below 2 Mbps while it donates; your own restores stay at full speed;
  - move it to another account, for example when it was set up in the wrong one. A device that backed up only donates in the new account: its earlier backups stay with the old account, encrypted with that account's key, which the device keeps.

## What's not allowed

Using the network to store illegal material, attempting to get around the sharing and download limits, sharing accounts, and interfering with other people's devices or data. Accounts that do so will be suspended and, where the law requires, reported.

## Why we're telling you all this

Because a network built on trust has to start with honesty. We believe private backup is something everyone deserves, and we'd rather explain our choices openly than hope nobody asks.

Questions or concerns: hello@sparepact.co.za
