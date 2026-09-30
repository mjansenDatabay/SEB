import copyright from './copyright.js';

export default {
  external: [
    'document',
    'SafeExamBrowser',
    'ilias',
  ],
  input: './seb.js',
  output: {
    file: '../dist/seb.js',
    format: 'iife',
    banner: copyright,
    globals: {
      document: 'document',
      SafeExamBrowser: 'SafeExamBrowser',
      ilias: 'il',
    },
  },
};
