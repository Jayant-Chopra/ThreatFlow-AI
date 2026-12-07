const path = require('node:path');

const repositoryRoot = path.resolve(__dirname, '../../../');

const builtInProjects = [
  {
    name: 'Express AST Test Suite',
    projectName: 'test-project',
    uploadPath: path.join(repositoryRoot, 'analyzer/test-project'),
  },
  {
    name: 'Demo Vulnerable App',
    projectName: 'demo-vuln-app',
    uploadPath: path.join(repositoryRoot, 'backend/demo-vuln-app'),
  },
  {
    name: 'Safe Clean Pipeline',
    projectName: 'pipeline-safe',
    uploadPath: path.join(repositoryRoot, 'analyzer/test-project/safe'),
  },
];

module.exports = { builtInProjects, repositoryRoot };