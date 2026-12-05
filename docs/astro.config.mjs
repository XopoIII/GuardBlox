// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightLinksValidator from 'starlight-links-validator';

const sidebar = [
	{
		label: 'Getting Started',
		items: [
			'getting-started/installation',
			'getting-started/quick-start',
			'getting-started/configuration',
			'getting-started/output',
		],
	},
	{
		label: 'Rules',
		items: [
			'rules',
			{
				label: 'Infrastructure',
				items: ['rules/gb000'],
			},
			{
				label: 'Trust boundary',
				items: [
					'rules/gb101',
					'rules/gb102',
					'rules/gb103',
					'rules/gb104',
					'rules/gb105',
					'rules/gb106',
					'rules/gb107',
					'rules/gb108',
					'rules/gb109',
					'rules/gb110',
					'rules/gb111',
				],
			},
			{
				label: 'Code execution',
				items: ['rules/gb201', 'rules/gb202', 'rules/gb203', 'rules/gb204'],
			},
			{
				label: 'Isolation and runtime',
				items: [
					'rules/gb301',
					'rules/gb302',
					'rules/gb303',
					'rules/gb304',
					'rules/gb306',
					'rules/gb307',
					'rules/gb308',
					'rules/gb309',
				],
			},
			{
				label: 'Hygiene',
				items: ['rules/gb401', 'rules/gb402', 'rules/gb403', 'rules/gb404'],
			},
			{
				label: 'Data and concurrency',
				items: ['rules/gb112', 'rules/gb113', 'rules/gb114', 'rules/gb115', 'rules/gb117'],
			},
			{
				label: 'LuneBlox',
				items: [
					'rules/lnb001',
					'rules/lnb002',
					'rules/lnb003',
					'rules/lnb004',
					'rules/lnb005',
				],
			},
			{
				label: 'Lute',
				items: [
					'rules/lt001',
					'rules/lt002',
					'rules/lt003',
					'rules/lt004',
					'rules/lt005',
				],
			},
			{
				label: 'Ecosystem',
				items: [
					'rules/gb901',
					'rules/gb902',
					'rules/gb903',
					'rules/gb904',
					'rules/gb905',
					'rules/gb906',
					'rules/gb910',
					'rules/gb911',
					'rules/gb921',
					'rules/gb116',
				],
			},
		],
	},
	{
		label: 'Guides',
		items: [
			'guides/metrics',
			'guides/mcp',
			'guides/studio',
			'guides/place',
			'guides/trace',
			'guides/outside-roblox',
			'guides/semantics',
			'guides/coding-agents',
			'guides/github-action',
			'guides/custom-rules',
			'guides/fixes',
			'guides/stability',
			'changelog',
		],
	},
];

const jsonLd = {
	'@context': 'https://schema.org',
	'@type': 'SoftwareApplication',
	name: 'Plut',
	applicationCategory: 'DeveloperApplication',
	operatingSystem: 'Linux, macOS, Windows',
	description:
		'A precise static security analyzer for Luau and Roblox projects. It follows client-controlled values to the server state they should never reach.',
	url: 'https://xopoiii.github.io/Plut/',
	codeRepository: 'https://github.com/XopoIII/Plut',
	license: 'https://github.com/XopoIII/Plut/blob/main/LICENSE-MIT',
	author: { '@type': 'Person', name: 'XopoIII' },
};

export default defineConfig({
	site: 'https://xopoiii.github.io',
	base: '/Plut',
	integrations: [
		starlight({
			title: 'Plut',
			disable404Route: true,
			description:
				'Plut is a static security analyzer for Luau and Roblox projects. It follows client-controlled values to the server state they should never reach.',
			social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/XopoIII/Plut' }],
			editLink: { baseUrl: 'https://github.com/XopoIII/Plut/edit/main/docs/' },
			lastUpdated: true,
			customCss: ['./src/styles/custom.css'],
			plugins: [starlightLinksValidator()],
			head: [
				{ tag: 'meta', attrs: { name: 'keywords', content: 'Plut, Luau, Roblox, static analysis, security, taint analysis, client to server, trust boundary, SARIF, MCP' } },
				{ tag: 'meta', attrs: { name: 'author', content: 'XopoIII' } },
				{ tag: 'meta', attrs: { name: 'robots', content: 'index, follow' } },
				{ tag: 'meta', attrs: { property: 'og:type', content: 'website' } },
				{ tag: 'meta', attrs: { property: 'og:title', content: 'Plut - static security analyzer for Luau and Roblox' } },
				{ tag: 'meta', attrs: { property: 'og:description', content: 'Follow client data to the server state it should never reach. Precise static analysis for Luau and Roblox projects.' } },
				{ tag: 'meta', attrs: { property: 'og:url', content: 'https://xopoiii.github.io/Plut/' } },
				{ tag: 'meta', attrs: { name: 'twitter:card', content: 'summary_large_image' } },
				{ tag: 'meta', attrs: { name: 'twitter:title', content: 'Plut - static security analyzer for Luau and Roblox' } },
				{ tag: 'meta', attrs: { name: 'twitter:description', content: 'Follow client data to the server state it should never reach.' } },
				{ tag: 'script', attrs: { type: 'application/ld+json' }, content: JSON.stringify(jsonLd) },
			],
			sidebar,
		}),
	],
});
