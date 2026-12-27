/* Optional user-activated procedural Web Audio cues for SyncGEM & GEM-Zero.
 * AudioContext starts strictly after an explicit user button click.
 */
(function (global) {
  "use strict";

  let ctx = null;
  let enabled = false;
  let engineOsc = null;
  let engineGain = null;
  let lastBeepMs = 0;

  function toggle() {
    if (!enabled) {
      const AudioCtx = global.AudioContext || global.webkitAudioContext;
      if (!AudioCtx) {
        return false;
      }
      if (!ctx) {
        ctx = new AudioCtx();
        engineOsc = ctx.createOscillator();
        engineGain = ctx.createGain();
        engineOsc.type = "sawtooth";
        engineOsc.frequency.value = 95;
        engineGain.gain.value = 0.0;
        engineOsc.connect(engineGain);
        engineGain.connect(ctx.destination);
        engineOsc.start();
      }
      if (ctx.state === "suspended") {
        ctx.resume();
      }
      enabled = true;
      beep(660, 0.08, 0.06);
      return true;
    }
    enabled = false;
    if (engineGain && ctx) {
      engineGain.gain.setTargetAtTime(0.0, ctx.currentTime, 0.04);
    }
    return false;
  }

  function beep(freq, durationSec, volume) {
    if (!enabled || !ctx) {
      return;
    }
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "square";
    osc.frequency.value = freq;
    gain.gain.value = volume || 0.05;
    osc.connect(gain);
    gain.connect(ctx.destination);
    const now = ctx.currentTime;
    osc.start(now);
    gain.gain.exponentialRampToValueAtTime(0.0001, now + durationSec);
    osc.stop(now + durationSec + 0.01);
  }

  function updateFlightAudio(thrustNorm, stallWarn, active) {
    if (!enabled || !ctx || !engineOsc || !engineGain) {
      return;
    }
    const targetGain = active ? 0.018 + 0.03 * Math.max(0, Math.min(1, thrustNorm)) : 0.0;
    const targetFreq = 72 + 185 * Math.max(0, Math.min(1, thrustNorm));
    engineOsc.frequency.setTargetAtTime(targetFreq, ctx.currentTime, 0.05);
    engineGain.gain.setTargetAtTime(targetGain, ctx.currentTime, 0.05);

    const nowMs = Date.now();
    if (active && stallWarn && nowMs - lastBeepMs > 280) {
      lastBeepMs = nowMs;
      beep(880, 0.11, 0.05);
    }
  }

  function alertTone(ok) {
    if (!enabled) {
      return;
    }
    beep(ok ? 580 : 220, ok ? 0.06 : 0.14, 0.05);
  }

  global.KildallAudio = {
    toggle,
    updateFlightAudio,
    alertTone,
    isEnabled: () => enabled,
  };
})(window);
