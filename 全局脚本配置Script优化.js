function main(config) {

  if (!config.rules) {
    config.rules = [];
  }

  let index = config.rules.findIndex(
    r => r.startsWith("MATCH,")
  );

  if (index !== -1) {
    config.rules[index] = "MATCH,DIRECT";
  } else {
    config.rules.push("MATCH,DIRECT");
  }

  return config;
}
