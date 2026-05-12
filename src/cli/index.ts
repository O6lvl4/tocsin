import yargs from "yargs";
import { hideBin } from "yargs/helpers";
import { scanCommand } from "./commands/scan.js";
import { watchCommand } from "./commands/watch.js";
import { initCommand } from "./commands/init.js";

yargs(hideBin(process.argv))
  .scriptName("tocsin")
  .usage("$0 <command> [options]")
  .command(scanCommand)
  .command(watchCommand)
  .command(initCommand)
  .demandCommand(1, "Run `tocsin --help` for usage")
  .strict()
  .help()
  .version()
  .parse();
