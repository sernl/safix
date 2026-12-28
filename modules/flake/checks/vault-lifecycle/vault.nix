# `fetchGit` reads the vault's committed tree into the store, as a locked
# flake input is, so an install reads what was committed and nothing newer.
{
  flake.safix.vault = {
    root = builtins.fetchGit ../vault;
    namingKey = "fc84b416cd03fedc2c02116b068d75c543d327361f19e3d18d9e8aa3de0f4ad2";
  };
}
