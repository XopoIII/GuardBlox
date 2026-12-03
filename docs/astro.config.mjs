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
				label: 'Ecosystem',
				items: [
					'rules/gb901',
					'rules/gb903',
					'rules/gb904',
					'rules/gb910',
					'rules/gb911',
					'rules/gb921',
				],
			},
		],
	},
	{
		label: 'Guides',
		items: ['guides/metrics', 'guides/mcp', 'guides/github-action', 'changelog'],
	},
];

export default defineConfig({
	site: 'https://xopoiii.github.io',
	base: '/GuardBlox',
	integrations: [
		starlight({
			title: 'GuardBlox',
			disable404Route: true,
			description: 'A precise static security analyzer for Luau and Roblox projects.',
			social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/XopoIII/GuardBlox' }],
			editLink: { baseUrl: 'https://github.com/XopoIII/GuardBlox/edit/main/docs/' },
			lastUpdated: true,
			customCss: ['./src/styles/custom.css'],
			plugins: [starlightLinksValidator()],
			sidebar,
		}),
	],
});
