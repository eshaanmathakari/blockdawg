// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract CaseRegistry {
    struct Case {
        uint256 id;
        string suspectAddress;
        string reportHash; // IPFS hash or SHA256 of the report
        uint256 timestamp;
        address investigator;
    }

    mapping(uint256 => Case) public cases;
    uint256 public caseCount;

    event CaseFiled(uint256 indexed caseId, string suspectAddress, string reportHash, address investigator);

    function fileCase(string memory _suspectAddress, string memory _reportHash) public {
        caseCount++;
        cases[caseCount] = Case(caseCount, _suspectAddress, _reportHash, block.timestamp, msg.sender);
        emit CaseFiled(caseCount, _suspectAddress, _reportHash, msg.sender);
    }

    function getCase(uint256 _id) public view returns (Case memory) {
        return cases[_id];
    }
}
