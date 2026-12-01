'use strict';

/**
 * Bazaar-indexable MCP payment helpers.
 *
 * This module is intentionally additive: existing HTTP x402 routes and the
 * legacy JSON-RPC MCP endpoint remain authoritative and unchanged. The
 * helpers expose exact same Base-USDC payment requirements in MCP-native form
 * so a compatible x402 MCP server can use them without duplicating pricing or
 * payment receiver configuration.
 */

const { declareDiscoveryExtension } = require('@x402/extensions/bazaar');
const x402 = require('./x402');

const SERVICE_NAME = 'PhantomOperator';
const SERVICE_TAGS = ['privacy', 'security', 'opsec', 'metadata', 'x402'];

function mcpToolName(route) {
  return String(route.id).replace(/-/g, '_');
}

function mcpInputSchema(route) {
  const schema = (route.bodySchema && route.bodySchema.properties) || {};
  return {
    type: 'object',
    properties: schema,
    required: (route.bodySchema && route.bodySchema.required) || [],
    additionalProperties: false,
  };
}

function discoveryExtension(route) {
  return declareDiscoveryExtension({
    toolName: mcpToolName(route),
    description: route.description,
    transport: 'streamable-http',
    inputSchema: mcpInputSchema(route),
    example: route.inputExample || {},
    output: { example: route.outputExample || {} },
  });
}

function requirements(route, baseUrl) {
  const amount = x402.atomic(route.priceUsd);
  const resourceUrl = `${baseUrl}/mcp/x402`;
  return {
    scheme: 'exact',
    network: x402.NETWORK,
    amount,
    maxAmountRequired: amount,
    asset: x402.USDC_BASE,
    payTo: x402.PAY_TO,
    maxTimeoutSeconds: 300,
    extra: { name: 'USD Coin', version: '2' },
    resource: resourceUrl,
    description: route.description,
    mimeType: 'application/json',
  };
}

function resource(route, baseUrl) {
  return {
    url: `${baseUrl}/mcp/x402`,
    description: route.description,
    mimeType: 'application/json',
    serviceName: SERVICE_NAME,
    tags: SERVICE_TAGS,
    iconUrl: `${baseUrl}/logo.png`,
  };
}

function toolDefinition(route, baseUrl) {
  return {
    name: mcpToolName(route),
    description: `${route.description} ($${route.priceUsd.toFixed(2)} USDC on Base via x402)`,
    inputSchema: mcpInputSchema(route),
    x402: {
      accepts: [requirements(route, baseUrl)],
      resource: resource(route, baseUrl),
      extensions: discoveryExtension(route),
    },
  };
}

module.exports = {
  SERVICE_NAME,
  SERVICE_TAGS,
  mcpToolName,
  mcpInputSchema,
  discoveryExtension,
  requirements,
  resource,
  toolDefinition,
};
