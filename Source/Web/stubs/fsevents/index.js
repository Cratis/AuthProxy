// Vite and Rollup fall back to their non-native watcher when fsevents is falsy.
// Remove this shim when upstream no longer pulls vulnerable tar through node-gyp.
module.exports = null;
