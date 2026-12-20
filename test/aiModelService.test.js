import test from 'node:test';
import assert from 'node:assert';
import { combineScores } from '../src/analysis/aiModelService.js';

test('falls back to rules when AI unavailable', () => {
  const r = combineScores({ score: 10, verdict: 'SAFE', reasons: ['x'] }, null);
  assert.equal(r.score, 10); assert.equal(r.ai, null);
});
test('blends rule and AI scores', () => {
  const r = combineScores(
    { score: 35, verdict: 'SAFE', reasons: ['urgency'] },
    { aiScore: 90, verdict: 'MALICIOUS', reasons: ['impersonation'], confidence: 0.9, model: 'm' });
  assert.equal(r.score, Math.round(0.45 * 35 + 0.55 * 90));
  assert.equal(r.verdict, 'SUSPICIOUS');
  assert.ok(r.reasons.some((x) => x.startsWith('AI model:')));
});
test('hard signal is never diluted', () => {
  const r = combineScores(
    { score: 100, verdict: 'MALICIOUS', reasons: ['Sender is explicitly blocked by user policy'] },
    { aiScore: 5, verdict: 'SAFE', reasons: [], confidence: 0.5, model: 'm' });
  assert.equal(r.score, 100); assert.equal(r.verdict, 'MALICIOUS');
});
