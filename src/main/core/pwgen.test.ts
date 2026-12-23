import { describe, it, expect } from 'vitest';
import {
  generateCsprngPassword,
  generatePassphrase,
  generatePasswordFromArgs,
  parsePwgenArgs,
  tokenizePwgenArgs,
  PASSPHRASE_WORDLIST,
} from './pwgen';

describe('CSPRNG pwgen', () => {
  it('embeds a clean, unique English wordlist of at least 2,048 words', () => {
    expect(PASSPHRASE_WORDLIST.length).toBeGreaterThanOrEqual(2048);
    const unique = new Set(PASSPHRASE_WORDLIST);
    expect(unique.size).toBe(PASSPHRASE_WORDLIST.length);
    for (const word of PASSPHRASE_WORDLIST) {
      expect(word).toMatch(/^[a-z]{3,9}$/);
    }
  });

  it('generates passwords with requested length and character-class guarantees', () => {
    const pwd = generateCsprngPassword({
      length: 24,
      useLower: true,
      useUpper: true,
      useDigits: true,
      useSymbols: true,
    });
    expect(pwd).toHaveLength(24);
    expect(pwd).toMatch(/[a-z]/);
    expect(pwd).toMatch(/[A-Z]/);
    expect(pwd).toMatch(/[0-9]/);
    expect(pwd).toMatch(/[^a-zA-Z0-9]/);
  });

  it('respects no-digits, no-upper, and avoid-ambiguous options', () => {
    for (let i = 0; i < 10; i++) {
      const pwd = generateCsprngPassword({
        length: 32,
        useUpper: false,
        useDigits: false,
        useSymbols: false,
        avoidAmbiguous: true,
      });
      expect(pwd).toHaveLength(32);
      expect(pwd).toMatch(/^[a-z]+$/);
      expect(pwd).not.toMatch(/[lI1O0]/);
    }
  });

  it('falls back safely to lowercase when all character classes are disabled', () => {
    const pwd = generateCsprngPassword({
      length: 12,
      useLower: false,
      useUpper: false,
      useDigits: false,
      useSymbols: false,
    });
    expect(pwd).toHaveLength(12);
    expect(pwd).toMatch(/^[a-z]+$/);
  });

  it('generates diceware/xkcd passphrases with custom separator and capitalization', () => {
    const phrase = generatePassphrase({ wordCount: 4, separator: '-', capitalize: false });
    const parts = phrase.split('-');
    expect(parts).toHaveLength(4);
    for (const word of parts) {
      expect(PASSPHRASE_WORDLIST).toContain(word);
    }

    const custom = generatePassphrase({ wordCount: 5, separator: '.', capitalize: true, includeNumber: true });
    const customParts = custom.split('.');
    expect(customParts).toHaveLength(6);
    expect(customParts[0]).toMatch(/^[A-Z]/);
    expect(customParts[5]).toMatch(/^[0-9]$/);
  });

  it('parses all Void and gopass pwgen argument forms', () => {
    expect(parsePwgenArgs([])).toMatchObject({ mode: 'password', length: 20, count: 1, useSymbols: false });
    expect(parsePwgenArgs(['32'])).toMatchObject({ mode: 'password', length: 32, count: 1 });
    expect(parsePwgenArgs(['-1', '24', '1'])).toMatchObject({ mode: 'password', length: 24, count: 1, onePerLine: true });
    expect(parsePwgenArgs(['-1', '--symbols', '24', '1'])).toMatchObject({ length: 24, count: 1, useSymbols: true });
    expect(parsePwgenArgs(['-y', '16'])).toMatchObject({ length: 16, useSymbols: true });
    expect(parsePwgenArgs(['-s', '16'])).toMatchObject({ length: 16, useSymbols: true });
    expect(parsePwgenArgs(['-0', '-A', '-B', '20'])).toMatchObject({
      length: 20,
      useDigits: false,
      useUpper: false,
      avoidAmbiguous: true,
    });
    expect(parsePwgenArgs(['-n', '20'])).toMatchObject({ length: 20, useDigits: true, useSymbols: false });
    expect(parsePwgenArgs(['-1', '--xkcd', '4', '1'])).toMatchObject({
      mode: 'passphrase',
      wordCount: 4,
      count: 1,
    });
    expect(parsePwgenArgs(['--xkcd', '6', '2', '--sep', '_'])).toMatchObject({
      mode: 'passphrase',
      wordCount: 6,
      count: 2,
      separator: '_',
    });
  });

  it('generates passwords from raw strings including empty, multi-count, and xkcd mode', () => {
    expect(generatePasswordFromArgs('')).toHaveLength(20);
    expect(generatePasswordFromArgs('   ')).toHaveLength(20);
    expect(generatePasswordFromArgs('32')).toHaveLength(32);

    const single = generatePasswordFromArgs('-1 24 1');
    expect(single).toHaveLength(24);
    expect(single).not.toContain('\n');

    const batch = generatePasswordFromArgs('-1 20 5').split('\n');
    expect(batch).toHaveLength(5);
    for (const item of batch) {
      expect(item).toHaveLength(20);
    }

    const withSymbols = generatePasswordFromArgs('-1 --symbols 24 1');
    expect(withSymbols).toHaveLength(24);
    expect(withSymbols).toMatch(/[^a-zA-Z0-9]/);

    const noDigitsNoCaps = generatePasswordFromArgs('-0 -A -B 28');
    expect(noDigitsNoCaps).toHaveLength(28);
    expect(noDigitsNoCaps).toMatch(/^[a-z]+$/);
    expect(noDigitsNoCaps).not.toMatch(/[lI1O0]/);

    const phrase = generatePasswordFromArgs('-1 --xkcd 4 1');
    expect(phrase.split('-')).toHaveLength(4);

    const defaultPhrase = generatePasswordFromArgs('--xkcd');
    expect(defaultPhrase.split('-')).toHaveLength(5);

    const p1 = generatePasswordFromArgs('32');
    const p2 = generatePasswordFromArgs('32');
    expect(p1).not.toBe(p2);
  });

  it('supports all gopass xkcd flags, quoted separators, prefix syntax, and onePerLine', () => {
    expect(tokenizePwgenArgs('--sep " " 5 1')).toEqual(['--sep', ' ', '5', '1']);
    expect(tokenizePwgenArgs("--xkcdsep='_' --xkcdlang=en")).toEqual(['--xkcdsep=_', '--xkcdlang=en']);

    expect(parsePwgenArgs(['-x'])).toMatchObject({ mode: 'passphrase', wordCount: 5, includeNumber: false });
    expect(parsePwgenArgs(['--xs', '.'])).toMatchObject({ mode: 'passphrase', separator: '.' });
    expect(parsePwgenArgs(['--xkcdsep', '_'])).toMatchObject({ mode: 'passphrase', separator: '_' });
    expect(parsePwgenArgs(['--xc'])).toMatchObject({ mode: 'passphrase', capitalize: true });
    expect(parsePwgenArgs(['--xkcdcapitalize'])).toMatchObject({ mode: 'passphrase', capitalize: true });
    expect(parsePwgenArgs(['--xn'])).toMatchObject({ mode: 'passphrase', includeNumber: true });
    expect(parsePwgenArgs(['--xkcdnumbers'])).toMatchObject({ mode: 'passphrase', includeNumber: true });
    expect(parsePwgenArgs(['--lang=en'])).toMatchObject({ mode: 'passphrase' });
    expect(parsePwgenArgs(['--xkcdlang=de', '--xl', 'en'])).toMatchObject({ mode: 'passphrase' });

    // Quoted space separator preserved
    const spaced = generatePasswordFromArgs('--sep " " 5 1');
    const spacedParts = spaced.split(' ');
    expect(spacedParts).toHaveLength(5);

    // --xn wires includeNumber: true
    const withNum = generatePasswordFromArgs('--xn 4 1').split('-');
    expect(withNum).toHaveLength(5);
    expect(withNum[4]).toMatch(/^[0-9]$/);

    // onePerLine honored for password count > 1
    const multiInline = generatePasswordFromArgs('12 3');
    expect(multiInline.split('\n')).toHaveLength(1);
    expect(multiInline.split(' ')).toHaveLength(3);

    const multiLines = generatePasswordFromArgs('-1 12 3');
    expect(multiLines.split('\n')).toHaveLength(3);
  });
});
