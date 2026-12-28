import { expect, test } from 'vitest';
import { imageAt } from '../src/model/util';
import { img, proc } from './synth';

test('historical image lookup takes the last image at a tied sequence', () => {
  const first = img({ seq: 5, path: '/bin/first' });
  const second = img({ seq: 5, path: '/bin/second' });
  const latest = img({ seq: 10, path: '/bin/latest' });
  const process = proc('100:1', [first, second, latest]);

  expect(imageAt(process, 5)).toBe(second);
  expect(imageAt(process, 9)).toBe(second);
  expect(imageAt(process, 10)).toBe(latest);
});

test('historical image lookup falls back to the first image before the exec history', () => {
  const first = img({ seq: 5, path: '/bin/first' });
  const second = img({ seq: 5, path: '/bin/second' });
  const process = proc('100:1', [first, second]);

  expect(imageAt(process, 4)).toBe(first);
  expect(imageAt(proc('101:1', []), 4)).toBeUndefined();
});
