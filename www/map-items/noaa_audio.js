/* "Weather radio" button (MAP header, MOP operator bar): live audio of the NOAA station the
   gateway's receiver is tuned to. Server side: map-items/api_noaa_audio.php, noaa_audio.py.

   Browsers only start sound after a click, so after a page reload the button asks to be
   pressed again ("tap to resume") instead of playing on its own. */
(function () {
  'use strict';
  // The pages load this before their header is built: wait for the button to exist.
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

  function init() {
  const btn = document.querySelector('[data-gb-radio]');
  if (!btn) return;
  const label = btn.querySelector('.gb-radio-label') || btn;
  const API = '/map-items/api_noaa_audio.php';
  const KEY = 'gbWeatherRadio';
  let audio = null;
  let on = false;
  let retryTimer = null;
  let statusTimer = null;
  let lastTime = 0;
  let lastProgress = 0;
  let station = null;
  // Bumped on every stop: a connect() or audio event from an earlier attempt sees a different
  // number and does nothing (no second, unstoppable player; no stale event killing a new one).
  let attempt = 0;

  function show(text, state, title) {
    label.textContent = text;
    btn.dataset.state = state;               // off | resume | connecting | playing | waiting
    btn.setAttribute('aria-pressed', on ? 'true' : 'false');
    btn.title = title || '';
  }

  function remember(value) {
    try { value ? localStorage.setItem(KEY, '1') : localStorage.removeItem(KEY); } catch (e) { /* private mode */ }
  }

  async function status() {
    try {
      const r = await fetch(API + '?status=1', { cache: 'no-store', credentials: 'same-origin' });
      if (!r.ok) return null;
      return await r.json();
    } catch (e) {
      return null;
    }
  }

  function stopAudio() {
    attempt += 1;
    if (audio) {
      audio.pause();
      audio.removeAttribute('src');
      audio.load();   // closes the connection
      audio = null;
    }
  }

  function retry(delay) {
    clearTimeout(retryTimer);
    stopAudio();
    if (on) retryTimer = setTimeout(connect, delay);
  }

  async function connect() {
    if (!on) return;
    stopAudio();
    const mine = attempt;
    const s = await status();
    if (!on || mine !== attempt) return;
    if (!s || !s.playable) {
      show('Weather radio: waiting', 'waiting', s ? 'No audio: ' + (s.reason || s.state) + '. Retrying…' : 'Cannot reach the gateway. Retrying…');
      retry(10000);
      return;
    }
    station = s.frequency;
    show('Weather radio: connecting', 'connecting', 'Connecting to ' + (station ? station + ' MHz' : 'the station') + '…');
    const a = new Audio(API + '?t=' + Date.now());
    audio = a;
    a.preload = 'none';
    const current = () => on && audio === a && mine === attempt;
    a.addEventListener('playing', () => {
      if (!current()) return;
      lastProgress = Date.now();
      show('Weather radio ' + (station || '') + ' ON', 'playing', 'Live NOAA Weather Radio' + (station ? ' on ' + station + ' MHz' : '') + '.' + (s.no_station ? ' The receiver hears only static: check the antenna.' : '') + ' Click to turn off.');
    });
    a.addEventListener('timeupdate', () => {
      if (current() && a.currentTime !== lastTime) { lastTime = a.currentTime; lastProgress = Date.now(); }
    });
    a.addEventListener('error', () => { if (current()) retry(3000); });
    a.addEventListener('ended', () => { if (current()) retry(2000); });
    lastProgress = Date.now();
    a.play().catch((e) => {
      if (!current()) return;   // paused by a newer attempt or by turning off
      if (e && e.name === 'NotAllowedError') {
        on = false;
        stopAudio();
        show('Weather radio (tap to resume)', 'resume', 'Your browser needs a click before it plays sound.');
      } else {
        retry(3000);
      }
    });
  }

  function watchdog() {
    // A stream that stops advancing (receiver retuning, network hiccup): reconnect.
    if (on && audio && Date.now() - lastProgress > 20000) retry(1000);
  }

  function turnOn() {
    clearTimeout(retryTimer);
    on = true;
    remember(true);
    lastTime = 0;
    connect();
    clearInterval(statusTimer);
    statusTimer = setInterval(watchdog, 5000);
  }

  function turnOff() {
    on = false;
    remember(false);
    clearTimeout(retryTimer);
    clearInterval(statusTimer);
    stopAudio();
    show('Weather radio', 'off', 'Listen to the NOAA Weather Radio station the gateway receives.');
  }

  btn.addEventListener('click', () => (on ? turnOff() : turnOn()));

  let wasOn = false;
  try { wasOn = localStorage.getItem(KEY) === '1'; } catch (e) { /* ignore */ }
  if (wasOn) {
    show('Weather radio (tap to resume)', 'resume', 'You were listening. Click to resume (browsers need a click before playing sound).');
  } else {
    show('Weather radio', 'off', 'Listen to the NOAA Weather Radio station the gateway receives.');
  }
  }
})();
