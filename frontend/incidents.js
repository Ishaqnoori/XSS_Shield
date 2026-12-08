/*
 * Notable real-world XSS attacks.
 * Every entry is taken from the linked original report — do not add
 * entries without a public source. Newest first.
 */
window.XSS_INCIDENTS = [
  {
    year: "2023–25",
    when: "Reported May 2025",
    title: "Operation RoundPress",
    type: "Stored",
    who: "Government and defence organisations linked to the war in Ukraine",
    what: "Attackers sent spearphishing emails containing XSS exploits. Opening the email in Roundcube, Horde, MDaemon or Zimbra webmail ran hidden JavaScript inside the victim's logged-in session, stealing credentials, contacts and messages. ESET attributes the campaign to the Russia-aligned Sednit (APT28) group.",
    why: "The webmail clients displayed email content without fully neutralising scripts. One of the flaws, CVE-2024-11182 in MDaemon, was a zero-day; the others were already known and had patches available.",
    source: "ESET Research",
    url: "https://www.eset.com/us/about/newsroom/research/eset-research-uncovers-operation-roundpress-russia-aligned-sednit-targets-entities-linked-to-the-ukraine-war-to-steal-confidential-data/"
  },
  {
    year: "2023",
    when: "June – August 2023",
    title: "Zimbra zero-day CVE-2023-37580",
    type: "Reflected",
    who: "Government organisations in Greece, Moldova, Tunisia, Vietnam and Pakistan",
    what: "Four separate groups used the same reflected XSS flaw in Zimbra's email server. Victims who clicked a crafted link had their emails and attachments stolen, auto-forwarding rules added, or their login tokens taken.",
    why: "A URL parameter was written straight into the web page without sanitisation, so script hidden in the link ran in the victim's mailbox. One campaign continued even after the patch because servers had not been updated.",
    source: "Google Threat Analysis Group",
    url: "https://blog.google/threat-analysis-group/zimbra-0-day-used-to-steal-email-data-from-government-organizations/"
  },
  {
    year: "2019",
    when: "Disclosed January 2019",
    title: "Fortnite account takeover",
    type: "Reflected",
    who: "Players of Fortnite (Epic Games)",
    what: "Check Point researchers showed that a single crafted link could take over a player's account, view personal data and buy in-game currency with the victim's card. Epic Games fixed the flaws after private disclosure.",
    why: "An old, forgotten Epic Games subdomain had an XSS bug in its search bar, and the login system redirected to it without validating a parameter, handing over the player's login token.",
    source: "Check Point Research",
    url: "https://research.checkpoint.com/2019/hacking-fortnite/"
  },
  {
    year: "2014",
    when: "September 2014",
    title: "eBay phishing listings",
    type: "Stored",
    who: "Buyers browsing eBay UK item listings",
    what: "Listings for cheap iPhones contained JavaScript that redirected visitors to a fake eBay login page built to steal passwords. The listings stayed live for more than 12 hours after being reported.",
    why: "eBay allowed sellers to put HTML and JavaScript in their listings, so the malicious code was stored on eBay itself and ran for every visitor.",
    source: "Infosecurity Magazine (reporting the BBC investigation)",
    url: "https://infosecurity-magazine.com/news/ebay-under-fire-after-cross-site"
  },
  {
    year: "2014",
    when: "11 June 2014",
    title: "TweetDeck self-retweeting worm",
    type: "Stored",
    who: "TweetDeck users, including the BBC Breaking News account",
    what: "A tweet containing script retweeted itself whenever it was viewed, spreading about 38,000 times in two minutes. Twitter took TweetDeck offline to fix it.",
    why: "TweetDeck displayed tweet text as live HTML instead of plain text, so any code inside a tweet ran in the reader's browser.",
    source: "The Register",
    url: "https://www.theregister.com/2014/06/11/twitter_tweetdeck_xss_vuln/"
  },
  {
    year: "2005",
    when: "4 October 2005",
    title: "The Samy worm on MySpace",
    type: "Stored",
    who: "MySpace users",
    what: "Script hidden in one profile sent its author a friend request from anyone who viewed it, then copied itself onto the viewer's own profile. Over one million users ran it within about 20 hours, and MySpace had to go offline to remove it.",
    why: "MySpace filtered some dangerous words but still let users insert raw HTML into their profiles, which the attacker used to hide working JavaScript.",
    source: "Wikipedia: Samy (computer worm)",
    url: "https://en.wikipedia.org/wiki/Samy_(computer_worm)"
  }
];
