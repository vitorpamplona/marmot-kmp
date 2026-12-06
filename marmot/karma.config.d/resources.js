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
