# Third-party notices

Praetor is licensed under the EUPL-1.2 ([`LICENSE`](LICENSE)). Its release archives and the
container image `ghcr.io/tekmora/praetor` also contain code that others wrote. This file
names each of those components with its version, its license and the copyright line its
upstream states, and carries the upstream license and notice texts the licenses require to
travel with a binary.

Every release archive carries this file, `LICENSE` and the `LICENSES/` directory, which
holds the full texts of the licenses named here that apply to shipped code. The container
image carries the same files under `/usr/local/share/praetor/`. Each archive also has a
CycloneDX and an SPDX SBOM that Syft writes during the release (`.goreleaser.yaml`, `sboms`).

The component tables are generated. `praetorctl sbom notices` (`make third-party-notices`)
rewrites their rows from `go.mod`, the root `Dockerfile`, the embedded npm lock
`tools/markdownlint/package-lock.json`, the interfig pin
`tools/figures/third_party/interfig/vendor.json`, and the embedded figure player's
`tools/figures/player/THIRD-PARTY-LICENSES.txt` with the lock the player is built from,
`tools/figures/package-lock.json`, and the embedded devcontainer CLI lock
`internal/devcontainer/cli/package-lock.json`. It keeps the copyright line each row already states
(`internal/supplychain/notices.go`). A component with no row yet, or a license outside the
reviewed set, stops the command until its row is written from the upstream license file.
`internal/supplychain/notices_test.go` fails when this file is not what the command writes,
and when the upstream license or notice text of a Go module or of a part of the figure player
is missing here verbatim.

The binaries also embed the documentation figure engine (`tools/figures/assets.go`): the
vendored interfig render source and the committed figure player, whose `player.js` bundles
interfig with React, react-dom and scheduler. Two tables list them, and
[Credits & Acknowledgements](docs/credits.md) credits them, as it credits every other project
praetor builds with, runs in CI or integrates with, from the curated list `docs/credits.yaml`.

<!-- REUSE-IgnoreStart -->

## Go standard library and runtime

Every binary statically links the Go standard library and runtime from the toolchain version
`go.mod` names.

| Component | Version | License | Copyright |
| :-- | :-- | :-- | :-- |
| Go standard library and runtime | 1.27.4 | BSD-3-Clause | `Copyright 2009 The Go Authors.` |

<!-- REUSE-IgnoreEnd -->

The Go license, verbatim from `LICENSE` in the Go source tree:

<!-- SPDX-SnippetBegin -->
<!-- SPDX-License-Identifier: BSD-3-Clause -->
<!-- SPDX-SnippetCopyrightText: 2009 The Go Authors. -->

```text
Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

<!-- SPDX-SnippetEnd -->

<!-- REUSE-IgnoreStart -->

## Go modules

The binaries link every module `go.mod` requires.

| Module | Version | License | Copyright |
| :-- | :-- | :-- | :-- |
| `github.com/go-viper/mapstructure/v2` | v2.6.0 | MIT | `Copyright (c) 2013 Mitchell Hashimoto` |
| `github.com/pelletier/go-toml/v2` | v2.4.3 | MIT | `Copyright (c) 2021 - 2023 Thomas Pelletier` |
| `github.com/santhosh-tekuri/jsonschema/v6` | v6.0.3 | Apache-2.0 | none stated in the upstream `LICENSE` |
| `github.com/tekmora/epitrop` | v0.3.0-rc.1 | EUPL-1.2 | `2026 lusoris <lusoris@pm.me>` |
| `github.com/yuin/goldmark` | v1.8.8 | MIT | `Copyright (c) 2019 Yusuke Inuzuka` |
| `go.yaml.in/yaml/v3` | v3.0.6 | MIT AND Apache-2.0 | `Copyright (c) 2006-2010 Kirill Simonov`, `Copyright (c) 2006-2011 Kirill Simonov`, `Copyright (c) 2011-2019 Canonical Ltd` |
| `golang.org/x/text` | v0.44.0 | BSD-3-Clause | `Copyright 2009 The Go Authors` |

<!-- REUSE-IgnoreEnd -->

### mapstructure v2 license (Go decoder of maps into structs; pronounced map-structure)

Verbatim from `LICENSE` in the module.

<!-- SPDX-SnippetBegin -->
<!-- SPDX-License-Identifier: MIT -->
<!-- SPDX-SnippetCopyrightText: 2013 Mitchell Hashimoto -->

```text
The MIT License (MIT)

Copyright (c) 2013 Mitchell Hashimoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

<!-- SPDX-SnippetEnd -->

### go-toml v2 license (Go TOML library; pronounced go tee-oh-em-el)

Verbatim from `LICENSE` in the module.

<!-- SPDX-SnippetBegin -->
<!-- SPDX-License-Identifier: MIT -->
<!-- SPDX-SnippetCopyrightText: 2021-2023 Thomas Pelletier -->

```text
The MIT License (MIT)

go-toml v2
Copyright (c) 2021 - 2023 Thomas Pelletier

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

<!-- SPDX-SnippetEnd -->

### jsonschema v6 license (JSON Schema validator for Go)

Verbatim from `LICENSE` in the module. The upstream states no copyright line; the Apache
License 2.0 is also in [`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt).

<!-- SPDX-SnippetBegin -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

```text

                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.
```

<!-- SPDX-SnippetEnd -->

### Epitrop catalog license and notices

The catalog package ships under EUPL-1.2. The following texts reproduce the tagged module's `LICENSE` and `NOTICE.md`.

<!-- SPDX-SnippetBegin -->
<!-- SPDX-License-Identifier: EUPL-1.2 -->
<!-- SPDX-SnippetCopyrightText: 2007, 2016 European Union -->

```text
EUROPEAN UNION PUBLIC LICENCE v. 1.2
EUPL © the European Union 2007, 2016

This European Union Public Licence (the ‘EUPL’) applies to the Work (as defined below) which is provided under the
terms of this Licence. Any use of the Work, other than as authorised under this Licence is prohibited (to the extent such
use is covered by a right of the copyright holder of the Work).
The Work is provided under the terms of this Licence when the Licensor (as defined below) has placed the following
notice immediately following the copyright notice for the Work:
                          Licensed under the EUPL
or has expressed by any other means his willingness to license under the EUPL.

1.Definitions
In this Licence, the following terms have the following meaning:
— ‘The Licence’:this Licence.
— ‘The Original Work’:the work or software distributed or communicated by the Licensor under this Licence, available
as Source Code and also as Executable Code as the case may be.
— ‘Derivative Works’:the works or software that could be created by the Licensee, based upon the Original Work or
modifications thereof. This Licence does not define the extent of modification or dependence on the Original Work
required in order to classify a work as a Derivative Work; this extent is determined by copyright law applicable in
the country mentioned in Article 15.
— ‘The Work’:the Original Work or its Derivative Works.
— ‘The Source Code’:the human-readable form of the Work which is the most convenient for people to study and
modify.
— ‘The Executable Code’:any code which has generally been compiled and which is meant to be interpreted by
a computer as a program.
— ‘The Licensor’:the natural or legal person that distributes or communicates the Work under the Licence.
— ‘Contributor(s)’:any natural or legal person who modifies the Work under the Licence, or otherwise contributes to
the creation of a Derivative Work.
— ‘The Licensee’ or ‘You’:any natural or legal person who makes any usage of the Work under the terms of the
Licence.
— ‘Distribution’ or ‘Communication’:any act of selling, giving, lending, renting, distributing, communicating,
transmitting, or otherwise making available, online or offline, copies of the Work or providing access to its essential
functionalities at the disposal of any other natural or legal person.

2.Scope of the rights granted by the Licence
The Licensor hereby grants You a worldwide, royalty-free, non-exclusive, sublicensable licence to do the following, for
the duration of copyright vested in the Original Work:
— use the Work in any circumstance and for all usage,
— reproduce the Work,
— modify the Work, and make Derivative Works based upon the Work,
— communicate to the public, including the right to make available or display the Work or copies thereof to the public
and perform publicly, as the case may be, the Work,
— distribute the Work or copies thereof,
— lend and rent the Work or copies thereof,
— sublicense rights in the Work or copies thereof.
Those rights can be exercised on any media, supports and formats, whether now known or later invented, as far as the
applicable law permits so.
In the countries where moral rights apply, the Licensor waives his right to exercise his moral right to the extent allowed
by law in order to make effective the licence of the economic rights here above listed.
The Licensor grants to the Licensee royalty-free, non-exclusive usage rights to any patents held by the Licensor, to the
extent necessary to make use of the rights granted on the Work under this Licence.

3.Communication of the Source Code
The Licensor may provide the Work either in its Source Code form, or as Executable Code. If the Work is provided as
Executable Code, the Licensor provides in addition a machine-readable copy of the Source Code of the Work along with
each copy of the Work that the Licensor distributes or indicates, in a notice following the copyright notice attached to
the Work, a repository where the Source Code is easily and freely accessible for as long as the Licensor continues to
distribute or communicate the Work.

4.Limitations on copyright
Nothing in this Licence is intended to deprive the Licensee of the benefits from any exception or limitation to the
exclusive rights of the rights owners in the Work, of the exhaustion of those rights or of other applicable limitations
thereto.

5.Obligations of the Licensee
The grant of the rights mentioned above is subject to some restrictions and obligations imposed on the Licensee. Those
obligations are the following:

Attribution right: The Licensee shall keep intact all copyright, patent or trademarks notices and all notices that refer to
the Licence and to the disclaimer of warranties. The Licensee must include a copy of such notices and a copy of the
Licence with every copy of the Work he/she distributes or communicates. The Licensee must cause any Derivative Work
to carry prominent notices stating that the Work has been modified and the date of modification.

Copyleft clause: If the Licensee distributes or communicates copies of the Original Works or Derivative Works, this
Distribution or Communication will be done under the terms of this Licence or of a later version of this Licence unless
the Original Work is expressly distributed only under this version of the Licence — for example by communicating
‘EUPL v. 1.2 only’. The Licensee (becoming Licensor) cannot offer or impose any additional terms or conditions on the
Work or Derivative Work that alter or restrict the terms of the Licence.

Compatibility clause: If the Licensee Distributes or Communicates Derivative Works or copies thereof based upon both
the Work and another work licensed under a Compatible Licence, this Distribution or Communication can be done
under the terms of this Compatible Licence. For the sake of this clause, ‘Compatible Licence’ refers to the licences listed
in the appendix attached to this Licence. Should the Licensee's obligations under the Compatible Licence conflict with
his/her obligations under this Licence, the obligations of the Compatible Licence shall prevail.

Provision of Source Code: When distributing or communicating copies of the Work, the Licensee will provide
a machine-readable copy of the Source Code or indicate a repository where this Source will be easily and freely available
for as long as the Licensee continues to distribute or communicate the Work.
Legal Protection: This Licence does not grant permission to use the trade names, trademarks, service marks, or names
of the Licensor, except as required for reasonable and customary use in describing the origin of the Work and
reproducing the content of the copyright notice.

6.Chain of Authorship
The original Licensor warrants that the copyright in the Original Work granted hereunder is owned by him/her or
licensed to him/her and that he/she has the power and authority to grant the Licence.
Each Contributor warrants that the copyright in the modifications he/she brings to the Work are owned by him/her or
licensed to him/her and that he/she has the power and authority to grant the Licence.
Each time You accept the Licence, the original Licensor and subsequent Contributors grant You a licence to their contributions
to the Work, under the terms of this Licence.

7.Disclaimer of Warranty
The Work is a work in progress, which is continuously improved by numerous Contributors. It is not a finished work
and may therefore contain defects or ‘bugs’ inherent to this type of development.
For the above reason, the Work is provided under the Licence on an ‘as is’ basis and without warranties of any kind
concerning the Work, including without limitation merchantability, fitness for a particular purpose, absence of defects or
errors, accuracy, non-infringement of intellectual property rights other than copyright as stated in Article 6 of this
Licence.
This disclaimer of warranty is an essential part of the Licence and a condition for the grant of any rights to the Work.

8.Disclaimer of Liability
Except in the cases of wilful misconduct or damages directly caused to natural persons, the Licensor will in no event be
liable for any direct or indirect, material or moral, damages of any kind, arising out of the Licence or of the use of the
Work, including without limitation, damages for loss of goodwill, work stoppage, computer failure or malfunction, loss
of data or any commercial damage, even if the Licensor has been advised of the possibility of such damage. However,
the Licensor will be liable under statutory product liability laws as far such laws apply to the Work.

9.Additional agreements
While distributing the Work, You may choose to conclude an additional agreement, defining obligations or services
consistent with this Licence. However, if accepting obligations, You may act only on your own behalf and on your sole
responsibility, not on behalf of the original Licensor or any other Contributor, and only if You agree to indemnify,
defend, and hold each Contributor harmless for any liability incurred by, or claims asserted against such Contributor by
the fact You have accepted any warranty or additional liability.

10.Acceptance of the Licence
The provisions of this Licence can be accepted by clicking on an icon ‘I agree’ placed under the bottom of a window
displaying the text of this Licence or by affirming consent in any other similar way, in accordance with the rules of
applicable law. Clicking on that icon indicates your clear and irrevocable acceptance of this Licence and all of its terms
and conditions.
Similarly, you irrevocably accept this Licence and all of its terms and conditions by exercising any rights granted to You
by Article 2 of this Licence, such as the use of the Work, the creation by You of a Derivative Work or the Distribution
or Communication by You of the Work or copies thereof.

11.Information to the public
In case of any Distribution or Communication of the Work by means of electronic communication by You (for example,
by offering to download the Work from a remote location) the distribution channel or media (for example, a website)
must at least provide to the public the information requested by the applicable law regarding the Licensor, the Licence
and the way it may be accessible, concluded, stored and reproduced by the Licensee.

12.Termination of the Licence
The Licence and the rights granted hereunder will terminate automatically upon any breach by the Licensee of the terms
of the Licence.
Such a termination will not terminate the licences of any person who has received the Work from the Licensee under
the Licence, provided such persons remain in full compliance with the Licence.

13.Miscellaneous
Without prejudice of Article 9 above, the Licence represents the complete agreement between the Parties as to the
Work.
If any provision of the Licence is invalid or unenforceable under applicable law, this will not affect the validity or
enforceability of the Licence as a whole. Such provision will be construed or reformed so as necessary to make it valid
and enforceable.
The European Commission may publish other linguistic versions or new versions of this Licence or updated versions of
the Appendix, so far this is required and reasonable, without reducing the scope of the rights granted by the Licence.
New versions of the Licence will be published with a unique version number.
All linguistic versions of this Licence, approved by the European Commission, have identical value. Parties can take
advantage of the linguistic version of their choice.

14.Jurisdiction
Without prejudice to specific agreement between parties,
— any litigation resulting from the interpretation of this License, arising between the European Union institutions,
bodies, offices or agencies, as a Licensor, and any Licensee, will be subject to the jurisdiction of the Court of Justice
of the European Union, as laid down in article 272 of the Treaty on the Functioning of the European Union,
— any litigation arising between other parties and resulting from the interpretation of this License, will be subject to
the exclusive jurisdiction of the competent court where the Licensor resides or conducts its primary business.

15.Applicable Law
Without prejudice to specific agreement between parties,
— this Licence shall be governed by the law of the European Union Member State where the Licensor has his seat,
resides or has his registered office,
— this licence shall be governed by Belgian law if the Licensor has no seat, residence or registered office inside
a European Union Member State.


                                                         Appendix

‘Compatible Licences’ according to Article 5 EUPL are:
— GNU General Public License (GPL) v. 2, v. 3
— GNU Affero General Public License (AGPL) v. 3
— Open Software License (OSL) v. 2.1, v. 3.0
— Eclipse Public License (EPL) v. 1.0
— CeCILL v. 2.0, v. 2.1
— Mozilla Public Licence (MPL) v. 2
— GNU Lesser General Public Licence (LGPL) v. 2.1, v. 3
— Creative Commons Attribution-ShareAlike v. 3.0 Unported (CC BY-SA 3.0) for works other than software
— European Union Public Licence (EUPL) v. 1.1, v. 1.2
— Québec Free and Open-Source Licence — Reciprocity (LiLiQ-R) or Strong Reciprocity (LiLiQ-R+).

The European Commission may update this Appendix to later versions of the above licences without producing
a new version of the EUPL, as long as they provide the rights granted in Article 2 of this Licence and protect the
covered Source Code from exclusive appropriation.
All other changes or additions to this Appendix require the production of a new EUPL version.
```

<!-- SPDX-SnippetEnd -->

<!-- SPDX-SnippetBegin -->
<!-- SPDX-License-Identifier: MIT -->
<!-- SPDX-SnippetCopyrightText: 2021-2099 Jitendra Adhikari -->

````text
# Third-party notices

epitropctl includes code from the projects below. Each keeps its own licence; the
notice it asks to carry follows its name.

## gronx

- Source: <https://github.com/adhocore/gronx> (Go module `github.com/adhocore/gronx`)
- Use: parses the five-field cron schedules of supervised jobs (`internal/config/trigger.go`,
  `internal/supervisor/trigger.go`).
- Licence: MIT

```text
MIT License

Copyright (c) 2021-2099 Jitendra Adhikari

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
````

<!-- SPDX-SnippetEnd -->

### github.com/yuin/goldmark license

Verbatim from `LICENSE` in the module.

<!-- SPDX-SnippetBegin -->
<!-- SPDX-License-Identifier: MIT -->
<!-- SPDX-SnippetCopyrightText: 2019 Yusuke Inuzuka -->

```text
MIT License

Copyright (c) 2019 Yusuke Inuzuka

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

<!-- SPDX-SnippetEnd -->

### go.yaml.in/yaml/v3 license

Verbatim from `LICENSE` in the module. The MIT text is also in
[`LICENSES/MIT.txt`](LICENSES/MIT.txt) and the Apache License 2.0 in
[`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt).

<!-- SPDX-SnippetBegin -->
<!-- SPDX-License-Identifier: MIT AND Apache-2.0 -->
<!-- SPDX-SnippetCopyrightText: 2006-2011 Kirill Simonov -->
<!-- SPDX-SnippetCopyrightText: 2011-2019 Canonical Ltd -->

```text

This project is covered by two different licenses: MIT and Apache.

#### MIT License ####

The following files were ported to Go from C files of libyaml, and thus
are still covered by their original MIT license, with the additional
copyright staring in 2011 when the project was ported over:

    apic.go emitterc.go parserc.go readerc.go scannerc.go
    writerc.go yamlh.go yamlprivateh.go

Copyright (c) 2006-2010 Kirill Simonov
Copyright (c) 2006-2011 Kirill Simonov

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

### Apache License ###

All the remaining project files are covered by the Apache license:

Copyright (c) 2011-2019 Canonical Ltd

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```

<!-- SPDX-SnippetEnd -->

### go.yaml.in/yaml/v3 NOTICE

Verbatim from `NOTICE` in the module, as section 4(d) of the Apache License 2.0 requires:

<!-- SPDX-SnippetBegin -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-SnippetCopyrightText: 2011-2016 Canonical Ltd. -->

```text
Copyright 2011-2016 Canonical Ltd.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```

<!-- SPDX-SnippetEnd -->

<!-- REUSE-IgnoreStart -->

## Container base image

The image is built on distroless. The root `Dockerfile` pins the tag below to a digest.

| Image | Tag | License | Copyright |
| :-- | :-- | :-- | :-- |
| `gcr.io/distroless/static-debian13` | nonroot | Apache-2.0 | none stated in the upstream `LICENSE` |

Distroless images are assembled from Debian packages. The image keeps each package's
copyright file at `/usr/share/doc/<package>/copyright` and its package record under
`/var/lib/dpkg/status.d/`. The Apache License 2.0 text is in
[`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt).

## npm packages of the Markdown gate

The binaries embed `tools/markdownlint/package.json` and its `package-lock.json` and write
them into an adopting repository, where `npm ci` installs the packages below from the npm
registry. The binaries contain the manifest and the lock, not the packages' code, and each
installed package brings its own license file. They are listed so an adopter can see what
the emitted gate installs. The table covers every runtime entry of the lock; licenses are
as the lock records them, copyright lines as each package's license file states them.

| Package | Version | License | Copyright |
| :-- | :-- | :-- | :-- |
| `@types/debug` | 4.1.13 | MIT | `Copyright (c) Microsoft Corporation.` |
| `@types/estree` | 1.0.11 | MIT | `Copyright (c) Microsoft Corporation.` |
| `@types/estree-jsx` | 1.0.5 | MIT | `Copyright (c) Microsoft Corporation.` |
| `@types/katex` | 0.16.8 | MIT | `Copyright (c) Microsoft Corporation.` |
| `@types/ms` | 2.1.0 | MIT | `Copyright (c) Microsoft Corporation.` |
| `@types/unist` | 2.0.11 | MIT | `Copyright (c) Microsoft Corporation.` |
| `@types/unist` | 3.0.3 | MIT | `Copyright (c) Microsoft Corporation.` |
| `acorn` | 8.19.0 | MIT | `Copyright (C) 2012-2022 by various contributors (see AUTHORS)` |
| `acorn-jsx` | 5.3.2 | MIT | `Copyright (C) 2012-2017 by Ingvar Stepanyan` |
| `ansi-regex` | 6.6.0 | MIT | `Copyright (c) Sindre Sorhus <sindresorhus@gmail.com> (https://sindresorhus.com)` |
| `argparse` | 3.0.4 | PSF-2.0 | `Copyright (c) 2001, 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009, 2010, 2011, 2012, 2013, 2014, 2015, 2016, 2017, 2018, 2019, 2020 Python Software Foundation; All Rights Reserved` |
| `character-entities` | 2.0.2 | MIT | `Copyright (c) 2015 Titus Wormer <tituswormer@gmail.com>` |
| `character-entities-legacy` | 3.0.0 | MIT | `Copyright (c) 2015 Titus Wormer <tituswormer@gmail.com>` |
| `character-reference-invalid` | 2.0.1 | MIT | `Copyright (c) 2015 Titus Wormer <tituswormer@gmail.com>` |
| `commander` | 15.1.0 | MIT | `Copyright (c) 2011 TJ Holowaychuk <tj@vision-media.ca>` |
| `debug` | 4.4.3 | MIT | `Copyright (c) 2014-2017 TJ Holowaychuk <tj@vision-media.ca>`, `Copyright (c) 2018-2021 Josh Junon` |
| `decode-named-character-reference` | 1.3.0 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `dequal` | 2.0.3 | MIT | `Copyright (c) Luke Edwards <luke.edwards05@gmail.com> (lukeed.com)` |
| `devlop` | 1.1.0 | MIT | `Copyright (c) 2023 Titus Wormer <tituswormer@gmail.com>` |
| `entities` | 9.0.0 | BSD-2-Clause | `Copyright (c) Felix Böhm` |
| `estree-util-is-identifier-name` | 3.0.0 | MIT | `Copyright (c) 2020 Titus Wormer <tituswormer@gmail.com>` |
| `estree-util-visit` | 2.0.0 | MIT | `Copyright (c) 2021 Titus Wormer <tituswormer@gmail.com>` |
| `get-east-asian-width` | 1.7.0 | MIT | `Copyright (c) Sindre Sorhus <sindresorhus@gmail.com> (https://sindresorhus.com)` |
| `is-alphabetical` | 2.0.1 | MIT | `Copyright (c) 2016 Titus Wormer <tituswormer@gmail.com>` |
| `is-alphanumerical` | 2.0.1 | MIT | `Copyright (c) 2016 Titus Wormer <tituswormer@gmail.com>` |
| `is-decimal` | 2.0.1 | MIT | `Copyright (c) 2016 Titus Wormer <tituswormer@gmail.com>` |
| `is-hexadecimal` | 2.0.1 | MIT | `Copyright (c) 2016 Titus Wormer <tituswormer@gmail.com>` |
| `js-yaml` | 5.5.0 | MIT | `Copyright (C) 2011-2015 by Vitaly Puzrin` |
| `jsonc-parser` | 3.3.1 | MIT | `Copyright (c) Microsoft` |
| `katex` | 0.19.1 | MIT | `Copyright (c) 2013-2020 Khan Academy and other contributors` |
| `markdownlint` | 0.42.1 | MIT | `Copyright (c) David Anson` |
| `micromark` | 4.0.3 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-core-commonmark` | 2.0.4 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-extension-directive` | 4.0.0 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-extension-gfm-autolink-literal` | 2.1.0 | MIT | `Copyright (c) 2020 Titus Wormer <tituswormer@gmail.com>` |
| `micromark-extension-gfm-footnote` | 2.1.0 | MIT | `Copyright (c) 2021 Titus Wormer <tituswormer@gmail.com>` |
| `micromark-extension-gfm-table` | 2.1.2 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-extension-math` | 3.1.0 | MIT | `Copyright (c) 2020 Titus Wormer <tituswormer@gmail.com>` |
| `micromark-extension-mdx-expression` | 3.0.1 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-extension-mdx-jsx` | 3.0.2 | MIT | `Copyright (c) 2020 Titus Wormer <tituswormer@gmail.com>` |
| `micromark-extension-mdx-md` | 2.0.0 | MIT | `Copyright (c) 2020 Titus Wormer <tituswormer@gmail.com>` |
| `micromark-extension-mdxjs` | 3.0.0 | MIT | `Copyright (c) 2020 Titus Wormer <tituswormer@gmail.com>` |
| `micromark-extension-mdxjs-esm` | 3.0.0 | MIT | `Copyright (c) 2020 Titus Wormer <tituswormer@gmail.com>` |
| `micromark-factory-destination` | 2.0.1 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-factory-label` | 2.0.1 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-factory-mdx-expression` | 2.0.3 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-factory-space` | 2.1.0 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-factory-title` | 2.0.1 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-factory-whitespace` | 2.0.1 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-util-character` | 2.1.1 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-util-chunked` | 2.0.1 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-util-classify-character` | 2.0.1 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-util-combine-extensions` | 2.0.1 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-util-decode-numeric-character-reference` | 2.0.2 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-util-edit-map` | 1.0.0 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-util-encode` | 2.0.1 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-util-events-to-acorn` | 2.0.3 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-util-html-tag-name` | 2.0.1 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-util-normalize-identifier` | 2.0.1 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-util-resolve-all` | 2.0.1 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-util-sanitize-uri` | 2.0.1 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-util-subtokenize` | 2.1.0 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-util-symbol` | 2.0.1 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `micromark-util-types` | 2.0.3 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |
| `ms` | 2.1.3 | MIT | `Copyright (c) 2020 Vercel, Inc.` |
| `parse-entities` | 4.0.2 | MIT | `Copyright (c) Titus Wormer <mailto:tituswormer@gmail.com>` |
| `parse5` | 8.1.1 | MIT | `Copyright (c) 2013-2019 Ivan Nikulin (ifaaan@gmail.com, https://github.com/inikulin)` |
| `re2js` | 2.10.0 | MIT | `Copyright (c) 2023 Oleksii Vasyliev` |
| `smol-toml` | 1.9.1 | BSD-3-Clause | `Copyright (c) Squirrel Chat et al., All rights reserved.` |
| `string-width` | 8.3.0 | MIT | `Copyright (c) Sindre Sorhus <sindresorhus@gmail.com> (https://sindresorhus.com)` |
| `strip-ansi` | 7.2.0 | MIT | `Copyright (c) Sindre Sorhus <sindresorhus@gmail.com> (https://sindresorhus.com)` |
| `unist-util-position-from-estree` | 2.0.0 | MIT | `Copyright (c) 2021 Titus Wormer <tituswormer@gmail.com>` |
| `unist-util-stringify-position` | 4.0.0 | MIT | `Copyright (c) 2016 Titus Wormer <tituswormer@gmail.com>` |
| `vfile-message` | 4.0.4 | MIT | `Copyright (c) Titus Wormer <tituswormer@gmail.com>` |

<!-- REUSE-IgnoreEnd -->

<!-- REUSE-IgnoreStart -->

## Vendored figure engine

The binaries embed the render source of interfig, vendored byte-identical at the upstream commit
`tools/figures/third_party/interfig/vendor.json` pins, with its upstream `LICENSE`
(`tools/figures/third_party/interfig/VENDOR.md`).

| Component | Commit | License | Copyright |
| :-- | :-- | :-- | :-- |
| `interfig` | ccfe85b4851957ac2adf88b4a9ddf9668b2882f1 | MIT | `Copyright (c) 2025 Vectorize AI, Inc.` |

## npm packages of the figure player

The embedded figure player `tools/figures/player/player.js` contains the code of the packages
below, bundled by esbuild from `tools/figures/package-lock.json`. The table covers every package
the player's `THIRD-PARTY-LICENSES.txt` names beside interfig; versions and licenses are as the
lock records them, copyright lines as each package's license file states them.

| Package | Version | License | Copyright |
| :-- | :-- | :-- | :-- |
| `react` | 19.3.1 | MIT | `Copyright (c) Meta Platforms, Inc. and affiliates.` |
| `react-dom` | 19.3.1 | MIT | `Copyright (c) Meta Platforms, Inc. and affiliates.` |
| `scheduler` | 0.28.0 | MIT | `Copyright (c) Meta Platforms, Inc. and affiliates.` |

<!-- REUSE-IgnoreEnd -->

### interfig license

The interfig license, verbatim from `LICENSE` in the upstream tree
(`tools/figures/third_party/interfig/upstream/LICENSE`):

<!-- SPDX-SnippetBegin -->
<!-- SPDX-License-Identifier: MIT -->
<!-- SPDX-SnippetCopyrightText: 2025 Vectorize AI, Inc. -->

```text
MIT License

Copyright (c) 2025 Vectorize AI, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

<!-- SPDX-SnippetEnd -->

### React, react-dom and scheduler license

React, react-dom and scheduler carry the same license, verbatim from each package's `LICENSE`:

<!-- SPDX-SnippetBegin -->
<!-- SPDX-License-Identifier: MIT -->
<!-- SPDX-SnippetCopyrightText: Meta Platforms, Inc. and affiliates. -->

```text
MIT License

Copyright (c) Meta Platforms, Inc. and affiliates.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

<!-- SPDX-SnippetEnd -->

<!-- REUSE-IgnoreStart -->

## npm packages of the devcontainer CLI

The binaries embed `internal/devcontainer/cli/package.json` and its `package-lock.json`
(`internal/devcontainer/cli.go`). Before a devcontainer build, praetorctl downloads the Node.js
release `internal/devcontainer/cli/node.json` pins from nodejs.org, refuses it unless its
SHA-256 is the pinned one, and runs that release's npm with `npm ci` to install the package
below from the npm registry into its tool cache. The binaries contain the manifest, the lock and
the pins, not the code of the CLI or of Node.js; the installed package and the Node.js archive
each bring their own license files. The table covers every runtime entry of the lock; licenses
are as the lock records them, copyright lines as each package's license file states them.

| Package | Version | License | Copyright |
| :-- | :-- | :-- | :-- |
| `@devcontainers/cli` | 0.89.0 | MIT | `Copyright (c) Microsoft Corporation.` |

<!-- REUSE-IgnoreEnd -->

## Vendored lefthook schema

The binaries embed `schema.json` of lefthook 2.2.2 (`evilmartians/lefthook`), unchanged, as
`internal/lefthookconfig/upstream/lefthook.schema.json` (`internal/lefthookconfig/form.go`). The
audit judges the hooks of a `lefthook.yml` with it.

<!-- SPDX-SnippetBegin -->
<!-- SPDX-License-Identifier: MIT -->
<!-- SPDX-SnippetCopyrightText: 2019 Arkweid -->

```text
The MIT License (MIT)

Copyright (c) 2019 Arkweid

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

<!-- SPDX-SnippetEnd -->

## Vendored client schemas

The binaries embed vendored client configuration and hook schemas under
`internal/clientschema/upstream/` (`internal/clientschema/clientschema.go`).
Generated type definitions for OpenAI Codex hooks (`internal/codexhook/events_gen.go`)
carry types and comments derived from the vendored Codex schemas.

### OpenAI Codex NOTICE

Verbatim from `NOTICE` in OpenAI Codex (`openai/codex`), as section 4(d) of the Apache License 2.0 requires:

<!-- SPDX-SnippetBegin -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-SnippetCopyrightText: 2025 OpenAI -->

```text
OpenAI Codex
Copyright 2025 OpenAI

This project includes code derived from [Ratatui](https://github.com/ratatui/ratatui), licensed under the MIT license.
Copyright (c) 2016-2022 Florian Dehau
Copyright (c) 2023-2025 The Ratatui Developers
```

<!-- SPDX-SnippetEnd -->
