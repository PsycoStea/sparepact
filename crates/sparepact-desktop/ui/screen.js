// The app's own screens, chosen by the app in the address:
// ?s=starting|notsetup|notrunning&os=linux|macos|windows[&u=<user>]
// Nothing here talks to the app; it only shows text.
(() => {
  const q = new URLSearchParams(location.search);
  const s = q.get('s') || 'starting', os = q.get('os') || '', u = q.get('u') || '';
  const screens = {
    starting: { head: 'Starting Sparepact…' },
    notsetup: {
      head: "Sparepact isn't set up for this account",
      body: {
        macos: 'Run the Sparepact installer while signed in to this account.',
        windows: 'Run the Sparepact installer while signed in to this account.',
        linux: 'Sparepact runs for the person who installed it. To run it for this account too, run this in a terminal:',
      }[os] || 'Install Sparepact while signed in to this account.',
      cmd: os === 'linux' && u ? 'sudo systemctl enable --now sparepact-agent@' + u : '',
      foot: true,
    },
    notrunning: {
      head: "The Sparepact service isn't running",
      body: {
        macos: 'It starts when you sign in. Signing out and back in, or restarting this Mac, starts it again.',
        windows: 'It starts with Windows. Restarting this PC starts it again.',
        linux: 'It starts with this computer. Restarting the computer starts it again, or run this in a terminal:',
      }[os] || 'It starts with this computer.',
      cmd: os === 'linux' && u ? 'sudo systemctl restart sparepact-agent@' + u : '',
      foot: true,
    },
  };
  const v = screens[s] || screens.starting;
  document.getElementById('head').textContent = v.head;
  document.getElementById('body').textContent = v.body || '';
  if (v.cmd) {
    document.getElementById('code').textContent = v.cmd;
    document.getElementById('cmd').hidden = false;
  }
  document.getElementById('foot').hidden = !v.foot;
})();
