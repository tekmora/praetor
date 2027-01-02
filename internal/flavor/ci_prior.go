// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package flavor

// CIWorkflowPriorExtension keeps frozen CI renderings identifiable as data rather than workflows.
const CIWorkflowPriorExtension = ".txt"

// The CI workflow templates moved to the hosted gate shape (#817): they run on a push to the
// default branch and on the pull request activities that can change what merges, and fail a
// draft in their first step instead of running it (templates/hostedgate.go). Every text the
// templates rendered before, since flavor apply first scaffolded them from templates/ (#463), is
// recorded here (TemplateItem.Prior), so a plain apply or adoption refreshes an unedited copy and
// leaves an edited one until --force. testdata/ci-prior/<template directory> holds each text, and
// TestCIWorkflowPriorTextsAreRecorded keeps the fixtures and these digests one set.
var (
	// priorGoCIDigests are the earlier texts of go/ci-go.yml.tmpl.
	priorGoCIDigests = map[string]string{
		"f309f998df57a6f5ebb16e2dd1d76ef92cb24cc66b0af49eeef7f58b36bf6313": "the Go CI job before digest-pinned actions (#1409)",
		"b98a1667451109dc48eff5f0071bdbbff55f3cd0d48973e48734bd69cf51e4af": "the Go CI job before review runs shared the pull request group",
		"1ae53e06f9b9495bea73929ef4801ca92b216219c01d1cb6f3ca90d1375f6b8c": "the Go CI job before its concurrency group",
		"36d5e19301f02efef3788fe3a1a7246fec40ea3a83c0358143d437652aba8cbc": "the Go CI job before its go.mod manifest guard",
		"cfe4c9e934d122e5588bde13252a1c17cb92c4231bf3528778134c0ec3dbad98": "the first embedded Go CI job, an unquoted 'on' key (#463)",
		"68921b5bd34b95510d973496d267ddf900709afe0c56ecd9938d785e823f6072": "the Go CI job on every push to main and every draft pull request (#520 to #817)",
	}
	// priorRustCIDigests are the earlier texts of rust/ci-rust.yml.tmpl, which rust-systems scaffolds, and
	// priorRustLibraryCIDigests those of rust/ci-rust-library.yml.tmpl, which rust-library scaffolds. A text is
	// Praetor output only for the flavor that wrote it (TemplateItem.Sibling): the library workflow compares
	// the API and the systems one does not, so one shared list let a change of flavor drop that check.
	priorRustCIDigests = map[string]string{
		"940945bdac05878eea19b71d9195ae65b5f6e50854fb46c12028d3ec6110dff9": "the Rust CI job before digest-pinned actions (#1409)",
		"cf0289a07c9b5582a011331843e0fbfad4a5e9690ce6d0028a4b463f0eb35e16": "the Rust CI job before review runs shared the pull request group",
		"bfb0f936c69a1f111d346859ffeb77abfbdc0d1d5762e3042ba437bc9ab80681": "the Rust CI job before its concurrency group",
		"06f6c49b38af50835f7c93678828d94e1a84a7d1a99a3523d576157912c57410": "the Rust CI job before its Cargo.toml manifest guard",
		"f66a2652591c6a3a1236a581b1d23dc92110d7d8b2f9164e4b8d0846c10357a4": "the first embedded Rust CI job, an unquoted 'on' key (#463)",
		"b850058606140c1e50ef0b27ba7f94c73d77ef3fb53b0c39b7f716fc6f5f517a": "the Rust CI job on every push to main and every draft pull request (#520 to #817)",
		"6f52fae7deba2f315727c6dab6051c8168b110852878394f903788079b15b32c": "the Rust CI job with build warnings as errors (#816)",
	}
	priorRustLibraryCIDigests = map[string]string{
		"ede39f6eba831f60960f6b5dcaea27bf272b11fcc35cfad4a29c068bf9fc8934": "the Rust library CI job before digest-pinned actions (#1409)",
		"33dad5b393d8a5a5f74a04fdea3094ec7ac95c38d09adcb22135a20a24a8e528": "the Rust library CI job before review runs shared the pull request group",
		"05dcbcf25ec18118897fa9aa9d9946e8b102bc3bee41a39a0a1c409cf5b0067e": "the Rust library CI job before the merge group baseline",
	}
	// priorFlutterCIDigests are the earlier texts of flutter/ci-flutter.yml.tmpl.
	priorFlutterCIDigests = map[string]string{
		"ca3ed8f896fa5b96d1bca7c081def53db1757d17d2707fb30c262ad3540e03ad": "the Flutter CI job before its token was limited to reading (#1154)",
		"2d2e3003b8a84ea3f59d0a19c52e69b3e318833aa01721f02305001aa776a3c4": "the Flutter CI job before digest-pinned actions (#1409)",
		"8107d73687d7a3fc4da7bf790db2462d718cf39a3e4e65776cce5cf2145d6813": "the Flutter CI job before review runs shared the pull request group",
		"87e594b6db9e298b56ca7558ff81828352d40ed550e0134d6baa6b8371785e7e": "the Flutter CI job before its concurrency group",
		"13ff5b2a881217b981aef5b8c2a4a732849611253f546afb1abf3c3fb9c661c8": "the Flutter CI job before its pubspec.yaml manifest guard",
		"047cebc48db2d96f0a7ce8feea7cedbe6b03c36a2fdb11962e22bd6fc3a351c6": "the first embedded Flutter CI job, an unquoted 'on' key (#463)",
		"d8992aca758301dc1f48783dfa1167bd462e8ce164367682b793df028d262e23": "the Flutter CI job on every push to main and every draft pull request (#520 to #817)",
	}
	// priorJVMCIDigests are the earlier texts of jvm/ci-jvm.yml.tmpl.
	priorJVMCIDigests = map[string]string{
		"982df4c1df18726c209fa79b53f26814bb38eab4545f05e9f1e7dd8d1da85964": "the JVM CI job before digest-pinned actions (#1409)",
		"041f48c4c85a0db24ba2bef780bc62d1864e9417e09127228fec5f7038b2ed47": "the JVM CI job before review runs shared the pull request group",
		"f2923e03c20fd2f2736d79d3f8426cd6fe1cc97b0f4dcc3f1a18b0b0cd255525": "the JVM CI job before its concurrency group",
		"64b84c2ecf75ac611c8802a615ba6026f622ac4f9341c2c8efa764f4d98d1bbd": "the JVM CI job before its Maven or Gradle manifest guard",
		"93b9e4332cb8a9f9b7cc83e0ac1d52ef62ef5d261a4ad0c022d54b8fc1b602bc": "the first embedded JVM CI job, an unquoted 'on' key (#463)",
		"391e27708b76d0883b9c96750bbc3d0441b6ca994c85fc5263faab2fabbc4e51": "the JVM CI job that ran a wrapper only with its executable bit set (#520)",
		"e5a22fdc467b7514aecc0e04f29bb496b62024e1a33f5026fb9e47763c9f1d47": "the JVM CI job on every push to main and every draft pull request (#527 to #817)",
	}
	// priorNodeCIDigests are the earlier texts of node/ci-node.yml.tmpl: the npm job before the
	// body branched on the package manager, then one text per manager and Yarn facts.
	priorNodeCIDigests = map[string]string{
		"b0f1793e9a166523b9947e32770d19bc643dea0097f2b7f08c6a1119b35dcfd8": "the Bun CI job before its token was limited to reading (#1154)",
		"db74d61766e4703ece410f59f52a20786c846d3509ddc36fb81057a14c0d49f2": "the Node CI job before digest-pinned actions (#1409)",
		"9bac691320491a7cc5422f931b89a24056fb0d1cb00658323334a6626931c4c4": "the Node CI job before digest-pinned actions (#1409)",
		"365360fba2746032b041d70aa05d4ad470e82474eb5bd697a1b63925ce69eeb0": "the Node CI job before digest-pinned actions (#1409)",
		"96a2ef2a672fa1213e2bf54541c4150c7c568caf92efcd080fe521b4d89a39bc": "the Node CI job before digest-pinned actions (#1409)",
		"b147531c6d8d69bd1fc3fd2b269de2623b1ad9e78f6038fde3de973f4861123a": "the Node CI job before digest-pinned actions (#1409)",
		"e4e32af75968145b6ce8730651cf118d76b7d7f6db6bed51f8b3c9f37a3f393b": "the Node CI job before digest-pinned actions (#1409)",
		"85c5f4b5db54a52a8700178d72f3b6718c4934868b44774bb146f4db6de18628": "the Node CI job before digest-pinned actions (#1409)",
		"08a2c23bd14c7ee37ff527c1c447f09349326bb2ca1ee5254fc6dcf0d3bf4203": "the Node CI job before digest-pinned actions (#1409)",
		"43dee6bfaaf7e023c1db3e6961987a6c4cec3897421c740e5aca51f12cb32e76": "the Node CI job before digest-pinned actions (#1409)",
		"cbe1e74df6f47f52b2c67285831d3f1370cdf3acbbc0d07c3e9f94495213b6b0": "the Node CI job before digest-pinned actions (#1409)",
		"e6d79ceabf9193eb6932279c6851eac04b063e9cf79f6cfafac787df5af85bf8": "the Node CI job before digest-pinned actions (#1409)",
		"540d89fa2697d87da9111e5acc074aa0ef9b0545f461b0c21b26d4498333c51e": "the yarn CI job before review runs shared the pull request group",
		"45e7d84134e4822037fcd3c1d8d42b540817ecf44719ca2275df0407a5baaaeb": "the yarn-lint CI job before review runs shared the pull request group",
		"13d2e5c3eab1caef87df78ff8bd0459ec3c59b8e61ccf8a48c76e65828208c4e": "the yarn-lint-build CI job before review runs shared the pull request group",
		"9aa155aef866c5a3e1dc020f0b2db8c7cbe640528d0b2933f84249d4947da6bc": "the yarn-build CI job before review runs shared the pull request group",
		"245caf7b099a9e3cc9039ca8549061377aea05ecc4df8a9d7125ca837bbc7469": "the yarn-berry CI job before review runs shared the pull request group",
		"c7c1859463e25be7af5b6852a45862960a52478520a7fc335a2c4f8a25b922df": "the yarn-berry-lint CI job before review runs shared the pull request group",
		"de447af02843eff954da8681888d18ec147ca481f92a4fd3cd0efca1a5466871": "the yarn-berry-lint-build CI job before review runs shared the pull request group",
		"b79870e73dabe22ce9fd6a1e04a7baed8a34f6270afe3bb04284a46cfdd9da40": "the yarn-berry-build CI job before review runs shared the pull request group",
		"ea820f20e39e9b7726ad04e627c1fb3898cde0ba967b6257a985a9a5a9984dd0": "the pnpm CI job before review runs shared the pull request group",
		"21b25c16a47abd31b0e81c160b74322ea4251731f7695807719ff3992b7ce883": "the npm CI job before review runs shared the pull request group",
		"1c0e0aae6c0c70ba5a648905514639528cd0fddb9b9300d76959f93e9fe3d7da": "the bun CI job before review runs shared the pull request group",
		"764e890bbfdf3268768101366d33a46c27309ede0a2defa3af68db40491b0ffb": "the Bun CI job before its concurrency group",
		"0d7d2a21edaf07fa9d0d1ef7123d1d1110a9d4216bb88f33fea45cdfd8d36978": "the npm CI job before its concurrency group",
		"dbd29da5da17be3ea5bde1cb73b4b7c3a53a9360e43304201923e9800a18df1e": "the pnpm CI job before its concurrency group",
		"3c6fec95431c5f5e1a40b240eb387fa80a131d8a01609190bd3007f1665c46e6": "the Yarn CI job before its concurrency group, Berry with build",
		"df5be0b723fb9d81068ea149992d7ba2cb755c6f41cb7ae5dedd4d22664d3a0a": "the Yarn CI job before its concurrency group, Berry with lint and build",
		"5e234ff5dbb1a5901fb240c9318cd2a3f6705d53b9c00bf3b915fd5943ceb3d5": "the Yarn CI job before its concurrency group, Berry with lint",
		"2b5f84804dbc435f6d8cf19b365c8278f229b3d319e768778bba796e9a08e0e3": "the Yarn CI job before its concurrency group, Berry",
		"77c0c341444e90e390b2956406154a1ff816261a5878ae504dfd7d89808edc09": "the Yarn CI job before its concurrency group, classic with build",
		"0c40b00f9e0d9a4c8133457b709515536f9e71312bc4702d67e3f0bb61b6dee6": "the Yarn CI job before its concurrency group, classic with lint and build",
		"1a2c615c00f8c6f84030728dc4ec363415598e7babe066a3c3930c2b5158c8fc": "the Yarn CI job before its concurrency group, classic with lint",
		"e6f58d985740c812caa47b4a9d1228b6f21bb2f43a51d1f98d142180de87a46c": "the Yarn CI job before its concurrency group, classic",
		"41c5dbc778b5ad99a3125119b6ba2996d2d753860933a40754e2ac6cb7fbc037": "the npm CI job before its package.json manifest guard",
		"7c2b68d9bb04d729f546cf1ed3125661e8c2cf0118f5bcf293f2e4784e37ddb4": "the pnpm CI job before its package.json manifest guard",
		"8dffa892746924bdac73bdd8c20927ee74741d507c11e6bd2fef498cfda35197": "the Bun CI job before its package.json manifest guard",
		"f4a6d68eb25d8f4387dd95612f299d96784d64ff99bd65ea1f4a95509b10fb1b": "the Yarn CI job before its package.json manifest guard, variant 0",
		"14ce19d9006a68b6a650804a0160f3d45e8ff5d2bdcdb42cb5c9e5dfeb8e1858": "the Yarn CI job before its package.json manifest guard, variant 1",
		"22fc5e7995c867de4e36c41791275f6e0b5027b6a044985aa5c477c846e5770f": "the Yarn CI job before its package.json manifest guard, variant 2",
		"c6082778dc93690d1c1360733d5f0e89014b4ef4f3fb7e84e5d14aa27b81027c": "the Yarn CI job before its package.json manifest guard, variant 3",
		"cdb31d7e28b457f956c14bb2582660d620d5743d71d0f5caf8416d5eddcdfb3d": "the Yarn CI job before its package.json manifest guard, variant 4",
		"a6865a95a10009820242b2dfe418f78bc0463b9613e2f929a64b44956ad37cd3": "the Yarn CI job before its package.json manifest guard, variant 5",
		"8d9a4fd87fda6b31f4675608460808d296e915712c39b7f879d0e6746b6c0b6d": "the Yarn CI job before its package.json manifest guard, variant 6",
		"70183b8c67ae2a3ef69db41e6bf2aba6da1d83638465422fa5c5377c95cd4179": "the Yarn CI job before its package.json manifest guard, variant 7",
		"92a76d8edd42bc00028becad3cac4986002764249ae6a98ffc7c9127bcb670c0": "the first embedded npm CI job, an unquoted 'on' key (#463)",
		"b60fd879db705586a64b245467eb59ca90e7041b38ee59f64928e796e88283ac": "the npm CI job on every push to main and every draft pull request (#520 to #817)",
		"056d18d93aaf17b20eb7e6efbb7f3f04b49dba8498f9c3d96af40da117a66523": "the pnpm CI job on every push to main and every draft pull request (#527 to #817)",
		"aaa6727f153216283f70ded514fa8b4c83b1a9dbc8b08be04604f8000e308a55": "the Bun CI job on every push to main and every draft pull request (#527 to #817)",
		"e3b0381092e293cca7fad8418670b67730a7c537fbe92c31654c1b2889bea227": "the Yarn 1 CI job without lint or build on every draft pull request (#527 to #817)",
		"87b8a559432a33558bdf2da6f70d13c85ed5499c8b4fb1b7397a4d5268655448": "the Yarn 1 CI job with lint on every draft pull request (#527 to #817)",
		"cf28d208a46eb33bd682671de700a58e5547cde7e51633d7ce46ab3fd97cd31a": "the Yarn 1 CI job with build on every draft pull request (#527 to #817)",
		"0cf10fd4c93f30e366ae98173fc2961cc5b2a7faca9066b2ce131d8d278cf28b": "the Yarn 1 CI job with lint and build on every draft pull request (#527 to #817)",
		"e569c2b4a9b3624e732a0186f51ee99ddd6774e1b8fe8d410d6ba4676a2cdf66": "the Yarn 2+ CI job without lint or build on every draft pull request (#527 to #817)",
		"15e52245c97cbd52bcd03d37461724bf78ab772f258aec3d08a6c352936098b7": "the Yarn 2+ CI job with lint on every draft pull request (#527 to #817)",
		"0d524b23fa6d94d64898ce5194e391f75568476565bfa42693e0b6bb30e7e015": "the Yarn 2+ CI job with build on every draft pull request (#527 to #817)",
		"3bb57bf4ad8987cd8cf48c8002c37d97aadad4df9efa0ec0076497258eb98926": "the Yarn 2+ CI job with lint and build on every draft pull request (#527 to #817)",
	}
)
