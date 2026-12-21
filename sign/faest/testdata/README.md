# Test vectors

The files in this directory hold test vectors for the building blocks of
FAEST and for complete signatures. They were converted to JSON from the test
vectors of the FAEST reference implementation,
<https://github.com/faest-sign/faest-ref> (files `tests/*_tvs.hpp`, tag
`nist-submission-v3.1.1`), which implements version 3.0 of the specification.

Each file is a JSON object whose keys have the form `namespace.name`, as in
the reference. Byte strings are in hexadecimal. In `faest.json.gz` the
signatures are replaced by the first 64 bytes of their SHAKE256 digest
(`hashed_signature`), as the reference does for other long values.

The reference implementation is distributed under the following license.

Copyright (c) 2023-2026 Sebastian Ramacher, AIT Austrian Institute of Technology

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED *AS IS*, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
