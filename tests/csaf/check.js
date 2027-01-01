// Checks CSAF 2.0 documents against the schema and the mandatory tests of the
// standard: node check.js FILE...
import { readFileSync } from "node:fs";
import * as basic from "@secvisogram/csaf-validator-lib/basic.js";
import validate from "@secvisogram/csaf-validator-lib/validate.js";

let failed = 0;
for (const file of process.argv.slice(2)) {
  const doc = JSON.parse(readFileSync(file, "utf8"));
  const result = await validate(Object.values(basic), doc);
  console.log(`${file}: ${result.isValid ? "valid" : "INVALID"}, ${result.tests.length} tests`);
  for (const t of result.tests.filter((t) => !t.isValid)) {
    console.log(`  ${t.name}: ${JSON.stringify(t.errors)}`);
  }
  failed += result.isValid ? 0 : 1;
}
process.exit(failed || process.argv.length < 3 ? 1 : 0);
