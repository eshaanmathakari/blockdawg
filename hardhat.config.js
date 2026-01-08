import "@nomicfoundation/hardhat-toolbox";
import dotenv from "dotenv";

dotenv.config();

// Validate required environment variables for mainnet deployment
function validateMainnetConfig() {
    if (!process.env.PRIVATE_KEY) {
        throw new Error("PRIVATE_KEY environment variable is required for mainnet deployment");
    }
    if (!process.env.ETHERSCAN_API_KEY && !process.env.BASESCAN_API_KEY) {
        console.warn("Warning: No Etherscan/Basescan API key found. Contract verification will not work.");
    }
}

// Only validate if deploying to mainnet
if (process.env.DEPLOY_NETWORK === "mainnet" || process.env.DEPLOY_NETWORK === "base") {
    validateMainnetConfig();
}

export default {
    solidity: {
        version: "0.8.19",
        settings: {
            optimizer: {
                enabled: true,
                runs: 200,
            },
        },
    },
    networks: {
        // Testnets
        baseSepolia: {
            url: "https://sepolia.base.org",
            accounts: process.env.PRIVATE_KEY ? [process.env.PRIVATE_KEY] : [],
            chainId: 84532,
        },
        sepolia: {
            url: process.env.SEPOLIA_RPC_URL || "https://rpc.sepolia.org",
            accounts: process.env.PRIVATE_KEY ? [process.env.PRIVATE_KEY] : [],
            chainId: 11155111,
        },
        // Mainnets
        mainnet: {
            url: process.env.ETHEREUM_RPC_URL || "https://eth-mainnet.g.alchemy.com/v2/" + (process.env.ALCHEMY_API_KEY || ""),
            accounts: process.env.PRIVATE_KEY ? [process.env.PRIVATE_KEY] : [],
            chainId: 1,
            gasPrice: process.env.GAS_PRICE ? parseInt(process.env.GAS_PRICE) : undefined,
        },
        base: {
            url: process.env.BASE_RPC_URL || "https://mainnet.base.org",
            accounts: process.env.PRIVATE_KEY ? [process.env.PRIVATE_KEY] : [],
            chainId: 8453,
            gasPrice: process.env.GAS_PRICE ? parseInt(process.env.GAS_PRICE) : undefined,
        },
    },
    etherscan: {
        apiKey: {
            mainnet: process.env.ETHERSCAN_API_KEY || "",
            base: process.env.BASESCAN_API_KEY || process.env.ETHERSCAN_API_KEY || "",
            sepolia: process.env.ETHERSCAN_API_KEY || "",
            baseSepolia: process.env.BASESCAN_API_KEY || process.env.ETHERSCAN_API_KEY || "",
        },
        customChains: [
            {
                network: "base",
                chainId: 8453,
                urls: {
                    apiURL: "https://api.basescan.org/api",
                    browserURL: "https://basescan.org",
                },
            },
            {
                network: "baseSepolia",
                chainId: 84532,
                urls: {
                    apiURL: "https://api-sepolia.basescan.org/api",
                    browserURL: "https://sepolia.basescan.org",
                },
            },
        ],
    },
};
