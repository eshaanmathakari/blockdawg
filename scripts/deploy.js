import hre from "hardhat";

async function main() {
    console.log("Deploying CaseRegistry...");

    const CaseRegistry = await hre.ethers.getContractFactory("CaseRegistry");
    const caseRegistry = await CaseRegistry.deploy();

    await caseRegistry.waitForDeployment();

    console.log("CaseRegistry deployed to:", await caseRegistry.getAddress());
}

main()
    .then(() => process.exit(0))
    .catch((error) => {
        console.error(error);
        process.exit(1);
    });
