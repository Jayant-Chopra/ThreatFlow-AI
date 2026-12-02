function getNodeCryptoMethod(origin) {
  if (origin?.kind !== 'builtin' || origin.module !== 'crypto') {
    return null;
  }
  const path = origin.memberPath.filter((name, index) => index !== 0 || name !== 'default');
  return path.length === 1 ? path[0] : null;
}

module.exports = { getNodeCryptoMethod };
