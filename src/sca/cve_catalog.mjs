// Curated C/C++ CVE Catalog (OpenSSL, cURL, Zlib, LibPNG, Expat, SQLite)
// Zero external runtime dependencies - pure Node.js ESM

export const CVE_CATALOG = [
  // OpenSSL
  {
    cve: 'CVE-2014-0160',
    package: 'openssl',
    title: 'OpenSSL TLS Heartbeat Memory Disclosure (Heartbleed)',
    vulnerableRanges: ['>=1.0.1 <=1.0.1f'],
    fixedVersion: '1.0.1g',
    cvss: {
      score: 7.5,
      severity: 'HIGH',
      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    },
    cwe: 'CWE-125',
    description: 'TLS heartbeat packet length mismatch allows remote memory disclosure of private keys.',
  },
  {
    cve: 'CVE-2014-0224',
    package: 'openssl',
    title: 'OpenSSL CCS Injection Man-in-the-Middle',
    vulnerableRanges: ['<1.0.1h'],
    fixedVersion: '1.0.1h',
    cvss: {
      score: 7.4,
      severity: 'HIGH',
      vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
    },
    cwe: 'CWE-310',
    description: 'ChangeCipherSpec injection vulnerability allows MITM attackers to force weak key material.',
  },
  {
    cve: 'CVE-2022-3602',
    package: 'openssl',
    title: 'OpenSSL X.509 Email Address Buffer Overflow',
    vulnerableRanges: ['>=3.0.0 <=3.0.6'],
    fixedVersion: '3.0.7',
    cvss: {
      score: 8.8,
      severity: 'HIGH',
      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H',
    },
    cwe: 'CWE-120',
    description: '4-byte buffer overflow in X.509 certificate email address verification (Punycode decoding).',
  },

  // cURL
  {
    cve: 'CVE-2023-38545',
    package: 'curl',
    title: 'cURL SOCKS5 Heap Buffer Overflow',
    vulnerableRanges: ['>=7.69.0 <=8.3.0'],
    fixedVersion: '8.4.0',
    cvss: {
      score: 9.8,
      severity: 'CRITICAL',
      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    },
    cwe: 'CWE-122',
    description: 'SOCKS5 proxy handshake heap buffer overflow allows arbitrary code execution via long hostnames.',
  },
  {
    cve: 'CVE-2022-35252',
    package: 'curl',
    title: 'cURL Control Code in Cookie Denial of Service',
    vulnerableRanges: ['<7.85.0'],
    fixedVersion: '7.85.0',
    cvss: {
      score: 7.5,
      severity: 'HIGH',
      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    },
    cwe: 'CWE-20',
    description: 'Control characters in HTTP response cookies cause parsing failures or crashes.',
  },

  // Zlib
  {
    cve: 'CVE-2022-37434',
    package: 'zlib',
    title: 'Zlib Inflate Heap Buffer Overflow',
    vulnerableRanges: ['<1.2.12.1'],
    fixedVersion: '1.2.12.1',
    cvss: {
      score: 9.8,
      severity: 'CRITICAL',
      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    },
    cwe: 'CWE-122',
    description: 'Heap buffer overflow in inflate.c via a crafted gzip header.',
  },

  // LibPNG
  {
    cve: 'CVE-2019-7317',
    package: 'libpng',
    title: 'LibPNG png_image_free Use-After-Free',
    vulnerableRanges: ['<1.6.37'],
    fixedVersion: '1.6.37',
    cvss: {
      score: 6.5,
      severity: 'MEDIUM',
      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H',
    },
    cwe: 'CWE-416',
    description: 'Use-after-free defect in png_image_free in png.c allows remote denial of service.',
  },

  // Expat
  {
    cve: 'CVE-2022-25235',
    package: 'expat',
    title: 'Expat XML Namespace Prefix Encoding Malformation',
    vulnerableRanges: ['<2.4.5'],
    fixedVersion: '2.4.5',
    cvss: {
      score: 9.8,
      severity: 'CRITICAL',
      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    },
    cwe: 'CWE-122',
    description: 'Heap buffer overflow in xmltok_impl.c when handling malformed XML namespace prefixes.',
  },
  {
    cve: 'CVE-2022-25236',
    package: 'expat',
    title: 'Expat XML Namespace Separator Character Crash',
    vulnerableRanges: ['<2.4.5'],
    fixedVersion: '2.4.5',
    cvss: {
      score: 9.8,
      severity: 'CRITICAL',
      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    },
    cwe: 'CWE-122',
    description: 'Malformed XML URI namespace separator character triggers heap corruption.',
  },

  // SQLite
  {
    cve: 'CVE-2019-8457',
    package: 'sqlite3',
    title: 'SQLite3 rtreenode() Heap Out-of-Bounds Read',
    vulnerableRanges: ['<3.28.0'],
    fixedVersion: '3.28.0',
    cvss: {
      score: 9.8,
      severity: 'CRITICAL',
      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    },
    cwe: 'CWE-125',
    description: 'Heap out-of-bounds read in rtreenode() allows denial of service or information leakage.',
  },
  {
    cve: 'CVE-2018-20346',
    package: 'sqlite3',
    title: 'SQLite3 FTS3 Remote Code Execution',
    vulnerableRanges: ['<3.26.0'],
    fixedVersion: '3.26.0',
    cvss: {
      score: 8.8,
      severity: 'HIGH',
      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H',
    },
    cwe: 'CWE-119',
    description: 'Integer overflow in FTS3 extension leads to memory corruption and code execution.',
  },
];
