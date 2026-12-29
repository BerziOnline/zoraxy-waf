// Same theme as the plugin UI (Zoraxy's localStorage key); print stays light.
document.documentElement.classList.toggle('dark', localStorage.getItem('theme') === 'dark');
document.getElementById('print').addEventListener('click', () => window.print());
// A closed list would be missing on paper.
addEventListener('beforeprint', () => document.querySelectorAll('details').forEach(d => { d.open = true; }));
