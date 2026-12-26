import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { ScaEngine } from '../src/sca/index.mjs';
import { CSemVer, satisfies } from '../src/sca/c_semver.mjs';
import { parseVcpkg } from '../src/sca/vcpkg_parser.mjs';
import { parseConanFile, parseConanLock } from '../src/sca/conan_parser.mjs';
import { parseCMake } from '../src/sca/cmake_parser.mjs';

test('CSemVer - parses and evaluates version ranges accurately', () => {
  assert.ok(satisfies('1.0.1f', '>=1.0.1 <=1.0.1f'));
  assert.ok(!satisfies('1.0.1g', '>=1.0.1 <=1.0.1f'));
  assert.ok(satisfies('7.80.0', '>=7.69.0 <=8.3.0'));
  assert.ok(satisfies('1.2.11', '<1.2.12.1'));
  assert.ok(!satisfies('1.2.13', '<1.2.12.1'));
});

test('vcpkg_parser - extracts dependencies from vcpkg.json', () => {
  const jsonContent = JSON.stringify({
    name: 'sample',
    dependencies: [
      'zlib',
      { name: 'openssl', 'version>=': '1.1.1u' }
    ]
  });
  const deps = parseVcpkg(jsonContent);
  assert.equal(deps.length, 2);
  assert.equal(deps[0].name, 'zlib');
  assert.equal(deps[1].name, 'openssl');
  assert.equal(deps[1].version, '1.1.1u');
});

test('conan_parser - extracts dependencies from conanfile.txt and conan.lock', () => {
  const txtContent = `
    [requires]
    openssl/1.0.1f
    curl/7.80.0@user/stable
  `;
  const deps = parseConanFile(txtContent);
  assert.equal(deps.length, 2);
  assert.equal(deps[0].name, 'openssl');
  assert.equal(deps[0].version, '1.0.1f');
  assert.equal(deps[1].name, 'curl');
  assert.equal(deps[1].version, '7.80.0');
});

test('cmake_parser - extracts FetchContent and find_package dependencies', () => {
  const cmakeContent = `
    set(LIBPNG_VER "1.6.30")
    FetchContent_Declare(
        expat
        GIT_TAG "v2.4.1"
    )
    FetchContent_Declare(
        curl
        GIT_TAG \${CURL_TAG_NOT_SET}
    )
    find_package(libpng \${LIBPNG_VER} REQUIRED)
    find_package(OpenSSL "1.1.1" REQUIRED)
  `;
  const deps = parseCMake(cmakeContent);
  assert.ok(deps.length >= 3, `Expected at least 3 dependencies, got ${deps.length}`);
  const expat = deps.find((d) => d.name === 'expat');
  assert.ok(expat);
  assert.equal(expat.version, '2.4.1');

  const libpng = deps.find((d) => d.name === 'libpng');
  assert.ok(libpng);
  assert.equal(libpng.version, '1.6.30');

  const openssl = deps.find((d) => d.name === 'openssl');
  assert.ok(openssl);
  assert.equal(openssl.version, '1.1.1');
});


test('ScaEngine - scans manifest files and flags known CVEs', () => {
  const sca = new ScaEngine();
  const vcpkgPath = path.resolve('fixtures/sca/vcpkg.json');
  const findings = sca.scanManifestFile(vcpkgPath);

  assert.ok(findings.length >= 2, `Expected at least 2 CVE findings, got ${findings.length}`);
  const heartbleed = findings.find((f) => f.cve === 'CVE-2014-0160');
  assert.ok(heartbleed, 'Expected Heartbleed CVE-2014-0160 to be flagged');

  const curlVuln = findings.find((f) => f.cve === 'CVE-2023-38545');
  assert.ok(curlVuln, 'Expected cURL SOCKS5 CVE-2023-38545 to be flagged');
});
