/* ismypchacked - every prompt the site offers, in one place.
   The prompt builder assembles them from these parts, so edit wording here only. */
(function () {
  const RULES = `GROUND RULES
1. Investigate read-only first. Change, delete, stop or uninstall nothing until you've shown me your findings and I've said yes to that specific action.
2. Never run, open, load, import or "test" a suspicious file. Analyse statically only: path, size, dates, digital signature, hash, header bytes, readable strings.
3. Never upload my files. You may look up a file hash, domain or IP online, but tell me which ones first.
4. Don't send my name, username, email or the contents of my personal files to any website.
5. If something needs admin rights, explain why first; I'll approve the Windows UAC prompt myself. Never disable Microsoft Defender, the firewall or UAC.
6. Prefer the least destructive fix (disable or quarantine before delete) and tell me when something can't be undone.
7. Explain in plain language. Label each finding Confirmed malicious / Suspicious / Normal, with the evidence.`;

  const IOCS = `Known indicators from confirmed cases (check for all of these):
- Scheduled tasks named "Windows Service Task" or "DTSWizard".
- %LOCALAPPDATA%\\Updates\\WindowsService.exe and Resource.bin; the folder C:\\ProgramData\\stermc (ISDbg.exe + a tiny MSIMG32.dll + a ~700 MB ISUIServices.dll + fake foretoken.xlsx / keystone.tif).
- %LOCALAPPDATA%\\Programs\\VoidTools with WindowsCodecs.dll and data.dat beside a genuine Everything.exe (the real Everything never ships those two files).
- Domain backend-beta.com (www.google.com.backend-beta.com, system.backend-beta.com), IP 31.7.60.154, port 85.
- Defender exclusions for cmd.exe or for any of the folders above.
- SHA-256: 5af9e89a7bfcfcae1c75de6acb7194b667d13776b61e79ea8aeab95f0af76bc7, 5f99ffa5936e0cb30fd9d1c3a47b8ee49f870201f790e81997024380f3427abb, c1f88d099af72cae6f6baaf7473da78279dc50b112f7fb68f93b5c3f29051c45, 574a48166ab46ee5c65fe265dfeeb110a5534b1a4d2c3c443565ba56a858553b, ce56cdc32c7bb0433a0993b8bf7dc4bd6155a0c8ebd352842adc1f8537b4d72c, 9f7356e6aff96b90afe2310ce5ef7f7f28136b2bc5b321dcce24763fdb7b1d6a.`;

  const STEP = {
    perf: `Performance snapshot
- Total RAM, % used, commit charge vs limit, uptime (with Fast Startup on, "Shut down" doesn't reset uptime).
- Top processes by RAM, by private (committed) memory and by CPU time; sample live CPU for 10 seconds.
- Flag Windows programs using unusual resources: cmd.exe, conhost.exe, svchost.exe, rundll32.exe, regsvr32.exe, dllhost.exe, explorer.exe, notepad.exe, more.com, msbuild.exe, msiexec.exe, RegAsm.exe, AppLaunch.exe. A normal cmd.exe uses a few MB and 1-2 threads; one with hundreds of MB, many threads and constant CPU, running elevated, with no visible command line or a missing parent, strongly suggests process hollowing (malware injected into a trusted program).
- For each flagged process: path, command line, parent, start time, owner, elevated or not, thread count, network connections.`,
    persist: `Persistence (what starts by itself)
- Every scheduled task outside \\Microsoft\\: action, trigger, run level, hidden flag, author, last run time and result. Red flags: programs in AppData, ProgramData, Temp or Public; names imitating Windows ("Windows Service Task", "Updater", "Wizard"); Hidden; "Run with highest privileges".
- Run/RunOnce registry keys (HKCU, HKLM, WOW6432Node) and Startup folders, and whether each is enabled (StartupApproved). A genuine signed program in a user folder can still be a trap if a fake DLL sits next to it - check its folder.
- Services and drivers whose files live in user, ProgramData or Temp folders, or are unsigned.
- WMI event subscriptions and Image File Execution Options (Debugger / VerifierDlls) hooks.`,
    files: `Inspect suspicious files without running them
For every file a suspicious task, service or startup entry points to, and everything in its folder:
- Size, created/modified dates, Authenticode signature status (Valid / NotSigned / HashMismatch), signer and SHA-256.
- The Zone.Identifier stream (Mark of the Web), which can show where it was downloaded from.
- DLL sideloading: a validly signed program next to an unsigned DLL named like a Windows DLL (MSIMG32.dll, WindowsCodecs.dll, version.dll, dbghelp.dll...); huge padded DLL/EXE files (hundreds of MB, padded to dodge antivirus).
- Fake documents: check the first bytes of any .xlsx/.docx/.pdf/.png/.jpg/.tif/.dat in that folder (real ones start with PK, %PDF, the PNG signature, FF D8, II*/MM*). A mismatch with very high entropy is almost certainly an encrypted payload.
- Readable strings: URLs, IPs, "stratum+tcp", "xmrig", "WinRing0", wallet addresses, browser data paths (Login Data, Cookies, Local State), Telegram, Discord, and suspicious imports like URLDownloadToFile.
- Small text/log files beside them (some malware writes down the process ID it injected into).`,
    defence: `Defences and network
- Microsoft Defender: real-time protection, behaviour monitoring, tamper protection, signature age, last scans and threat history.
- Defender exclusions (needs admin). Red flag: exclusions I didn't add - especially cmd.exe, powershell.exe, System32 files, AppData/ProgramData subfolders, or extensions like .exe and .dll.
- Established network connections with their owning process. Flag ports other than 80/443/53 and processes that shouldn't be online. Check the hosts file for odd entries.
- If a process looks injected and proof is needed, with my admin approval you may READ its memory (read-only) to look for injected executable regions and miner/stealer strings. Never dump or save it to disk.`,
    exclusionsOnly: `Defender exclusions and status
- Microsoft Defender: real-time protection, tamper protection, signature age, threat history.
- Defender exclusions (needs admin; explain first). Red flag: exclusions I didn't add - especially cmd.exe, powershell.exe, System32 files, AppData/ProgramData subfolders, or .exe/.dll extensions.`,
    origin: `Where did it come from?
- Cracked-software traces: Downloads/Desktop items named crack, patch, keygen, activator, repack, getintopc, "Setup_Install"; signed installers with a broken signature (HashMismatch); KMS activators (IFEO on SppExtComObj.exe, "KMS_Emulation"); PowerShell history lines like "irm <site> | iex".
- Match the creation time of malicious folders against other files created in the same few minutes.`,
    stealer: `Info-stealer checks
- Recently created or modified executables in AppData/Temp/ProgramData in the last 60 days.
- Programs or tasks that read browser data (Login Data, Cookies, Local State, Web Data) or crypto-wallet folders; strings mentioning Telegram bot APIs, Discord webhooks, or file-sharing upload sites.
- Unknown browser extensions in Chrome/Edge/Brave/Firefox profiles (list name, ID, permissions).`,
    storage: `Storage and health (quick)
- Free disk space; the biggest folders in my profile and AppData (npm/pip/yarn caches, app caches, old app versions, the Windows Update download cache).
- SSD health, battery health (powercfg /batteryreport: design vs full-charge capacity, cycle count), and pending Windows, driver and BIOS updates.`,
    report: `Report, then wait
1. A verdict: CLEAN / NEEDS A LOOK / LIKELY INFECTED, and how sure you are.
2. A findings table: item, location, what it is, evidence, verdict.
3. If infected, the attack chain in plain words: how it got in, how it starts, what it does, who it talks to.
4. A numbered cleanup plan in the safest order: block its network address -> disable its startup entries/tasks -> stop its processes -> quarantine or delete its files -> remove malicious Defender exclusions -> Defender full scan + Microsoft Defender Offline scan.
5. What I must do myself: change important passwords from a different device (email first), sign out of other sessions, turn on two-factor sign-in, uninstall the cracked software.
Then STOP and ask me which steps to carry out. Do each approved step one at a time and check it worked.`
  };

  const FOCUS_LINE = {
    all: 'hidden malware - especially crypto miners, password/info-stealers and loaders that come bundled with cracked software - and anything else slowing it down',
    miners: 'hidden crypto miners (and the loaders that install them) that come bundled with cracked software',
    stealers: 'password and info-stealers and the loaders that install them, which usually come bundled with cracked software',
    performance: 'anything slowing it down or eating RAM, CPU or storage - and whether any of it is hidden malware such as a crypto miner'
  };

  function stepsFor(mode, focus) {
    const s = [];
    if (mode === 'quick') {
      s.push(STEP.perf, STEP.persist, STEP.exclusionsOnly);
      if (focus === 'stealers') s.push(STEP.stealer);
      if (focus === 'performance') s.push(STEP.storage);
    } else {
      s.push(STEP.perf, STEP.persist, STEP.files, STEP.defence, STEP.origin);
      if (focus === 'all' || focus === 'stealers') s.push(STEP.stealer);
      if (focus === 'all' || focus === 'performance') s.push(STEP.storage);
    }
    return s;
  }

  function agentPrompt(mode = 'deep', focus = 'all') {
    const steps = stepsFor(mode, focus);
    steps.push(IOCS, STEP.report);
    const body = steps.map((t, i) => `STEP ${i + 1} - ${t}`).join('\n\n');
    return `I want you to check my Windows PC for ${FOCUS_LINE[focus]}. ${mode === 'quick' ? 'Do a quick check (about 5-10 minutes) and tell me if a deeper look is needed.' : 'Be thorough.'} Work carefully and safely.\n\n${RULES}\n\n${body}`;
  }

  function guidedChatPrompt(mode = 'deep', focus = 'all') {
    const steps = stepsFor(mode, focus);
    steps.push(IOCS);
    const list = steps.map((t, i) => `${i + 1}. ${t.split('\n')[0]}`).join('\n');
    return `You can't see my PC, so guide me through checking my Windows PC for ${FOCUS_LINE[focus]}.

How we'll work:
- Give me ONE read-only PowerShell command at a time, explain in one sentence what it shows, and wait for me to paste the output back.
- Only use commands that read information. Never give me commands that delete, change settings, download files, or disable Microsoft Defender, the firewall or UAC.
- Never ask me to run "irm ... | iex" or any script from the internet.
- Tell me when a command needs an Administrator PowerShell.
- Don't ask for my passwords, emails or personal files. If output contains my username, I may replace it with <user>.
- Explain results in plain language and label each finding Confirmed malicious / Suspicious / Normal.

Cover these areas, in order:
${list}

Reference details:
${IOCS}

At the end, give me a verdict (CLEAN / NEEDS A LOOK / LIKELY INFECTED), a findings table, and - only if needed - a safe cleanup plan in this order: disable its startup tasks/entries, end its processes, quarantine or delete its files, remove malicious Defender exclusions, run a Defender full scan and a Microsoft Defender Offline scan, then change passwords from a different device.`;
  }

  const EXPLAIN = `Below is a read-only security report from the ismypchacked scanner for my Windows PC. Explain it in plain language:
1. The overall verdict (clean / needs a look / likely infected) and how confident you are.
2. Go through each RED and YELLOW finding: what it is, whether it's likely malicious or normal (many HP, Dell, Intel, NVIDIA and Microsoft items are normal; developer tools add hosts-file lines), and why.
3. If anything looks malicious, give me a safe step-by-step cleanup in this order: disable its startup task or entry, end its process, quarantine or delete its files, remove malicious Defender exclusions, run a Defender full scan and a Microsoft Defender Offline scan, then change passwords from a different device.
Don't tell me to run unknown scripts or to disable Microsoft Defender. Ask me for more detail if a finding is ambiguous.

REPORT:
`;

  function build({ tool = 'claude-code', mode = 'deep', focus = 'all', haveReport = false } = {}) {
    if (tool === 'claude-code') return agentPrompt(mode, focus);
    if (haveReport) return EXPLAIN + '<paste the contents of ismypchacked-report.txt here>';
    return guidedChatPrompt(mode, focus);
  }

  window.PROMPTS = { agentPrompt, guidedChatPrompt, EXPLAIN, build };
})();
