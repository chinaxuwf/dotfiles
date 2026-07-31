function main(config) {
  if (!config.rules) {
    config.rules = [];
  }
  config.rules.push("MATCH,DIRECT");
  return config;
}
