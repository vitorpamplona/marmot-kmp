/*
 * Copyright (c) 2025 Vitor Pamplona
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to use,
 * copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
 * Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN
 * AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package com.vitorpamplona.marmot

import com.vitorpamplona.quartz.utils.GZip
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

actual class TestResourceLoader {
    @OptIn(ExperimentalEncodingApi::class)
    actual fun loadDecompressString(file: String): String {
        val b64: dynamic =
            js(
                """
                (() => {
                    if (typeof process !== 'undefined' && process.versions && process.versions.node) {
                        const fs = process.getBuiltinModule('fs');
                        const root = process.env.TEST_RESOURCES_ROOT;
                        if (!root) {
                            throw new Error('TEST_RESOURCES_ROOT is not set');
                        }
                        return fs.readFileSync(root + '/' + file).toString('base64');
                    }
                    const xhr = new XMLHttpRequest();
                    xhr.open('GET', '/base/resources/' + file, false);
                    xhr.overrideMimeType('text/plain; charset=x-user-defined');
                    xhr.send(null);
                    if (xhr.status >= 200 && xhr.status < 300) {
                        const text = xhr.responseText;
                        let binary = '';
                        for (let i = 0; i < text.length; i++) {
                            binary += String.fromCharCode(text.charCodeAt(i) & 0xff);
                        }
                        return btoa(binary);
                    }
                    throw new Error('Resource not found: ' + file + ' (HTTP ' + xhr.status + ')');
                })()
                """,
            )
        return GZip.decompress(Base64.decode(b64 as String))
    }

    actual fun loadString(file: String): String {
        val result: dynamic =
            js(
                """
                (() => {
                    if (typeof process !== 'undefined' && process.versions && process.versions.node) {
                        const fs = process.getBuiltinModule('fs');
                        const root = process.env.TEST_RESOURCES_ROOT;
                        if (!root) {
                            throw new Error('TEST_RESOURCES_ROOT is not set');
                        }
                        return fs.readFileSync(root + '/' + file, 'utf8');
                    }
                    const xhr = new XMLHttpRequest();
                    xhr.open('GET', '/base/resources/' + file, false);
                    xhr.send(null);
                    if (xhr.status >= 200 && xhr.status < 300) {
                        return xhr.responseText;
                    }
                    throw new Error('Resource not found: ' + file + ' (HTTP ' + xhr.status + ')');
                })()
                """,
            )
        return result as String
    }
}
