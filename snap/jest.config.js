module.exports = {
  preset: '@metamask/snaps-jest',
  transform: { '^.+\\.[jt]sx?$': ['@swc/jest', { isModule: 'unknown', jsc: { parser: { syntax: 'typescript', tsx: true }, transform: { react: { runtime: 'automatic', importSource: '@metamask/snaps-sdk' } } } }] },
  // Many of MetaMask's packages are ESM-only, and this test environment is CommonJS: compile them all.
  transformIgnorePatterns: [],
};
