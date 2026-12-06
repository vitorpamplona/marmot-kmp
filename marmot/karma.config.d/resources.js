const path = require('path');

// Serve src/commonTest/resources under /base/resources/ for browser tests.
const resourcesDir = process.env.TEST_RESOURCES_ROOT;
if (resourcesDir) {
    config.files.push({
        pattern: path.join(resourcesDir, '**/*'),
        watched: false,
        included: false,
        served: true,
        nocache: false,
    });
    config.proxies = Object.assign({}, config.proxies, {
        '/base/resources/': '/absolute' + resourcesDir + '/',
    });
}

config.client = Object.assign({}, config.client, {
    mocha: Object.assign({}, (config.client && config.client.mocha) || {}, {
        timeout: 600000,
    }),
});
config.browserNoActivityTimeout = 600000;

// While a long test keeps the browser's only thread busy it cannot answer socket.io's ping (5 s by
// default), and Karma drops it after waiting 2 s for a reconnect, failing the whole run (mls-kmp's
// v1.6.0 release hit this on macOS). Give both the 10 minutes the tests get above, and let the
// browser reconnect a few times.
config.pingTimeout = 600000;
config.browserDisconnectTimeout = 600000;
config.browserDisconnectTolerance = 3;
