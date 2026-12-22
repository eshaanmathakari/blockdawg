// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract CaseRegistry {
    struct Case {
        uint256 id;
        uint256 chainId;
        string suspectAddress;
        bytes32 manifestPin; // SHA-256 content pin of the tracer manifest
        uint32 revision;
        uint256 timestamp;
        address investigator;
    }

    address public owner;
    mapping(address => bool) public authorizedReporters;
    mapping(uint256 => Case) public cases;
    uint256 public caseCount;

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event ReporterUpdated(address indexed reporter, bool authorized);
    event CaseFiled(
        uint256 indexed caseId,
        uint256 indexed chainId,
        string suspectAddress,
        bytes32 manifestPin,
        uint32 revision,
        address indexed investigator
    );
    event CaseRevised(
        uint256 indexed caseId,
        bytes32 indexed manifestPin,
        uint32 revision,
        address indexed investigator
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier onlyAuthorized() {
        require(msg.sender == owner || authorizedReporters[msg.sender], "not authorized");
        _;
    }

    constructor() {
        owner = msg.sender;
        authorizedReporters[msg.sender] = true;
        emit OwnershipTransferred(address(0), msg.sender);
        emit ReporterUpdated(msg.sender, true);
    }

    function transferOwnership(address _newOwner) external onlyOwner {
        require(_newOwner != address(0), "zero address");
        address previousOwner = owner;
        owner = _newOwner;
        emit OwnershipTransferred(previousOwner, _newOwner);
    }

    function setReporter(address _reporter, bool _authorized) external onlyOwner {
        require(_reporter != address(0), "zero address");
        authorizedReporters[_reporter] = _authorized;
        emit ReporterUpdated(_reporter, _authorized);
    }

    function fileCase(
        uint256 _chainId,
        string calldata _suspectAddress,
        bytes32 _manifestPin
    ) external onlyAuthorized returns (uint256) {
        require(_chainId > 0, "invalid chain id");
        require(bytes(_suspectAddress).length > 0, "empty suspect address");
        require(_manifestPin != bytes32(0), "empty manifest pin");

        caseCount++;
        cases[caseCount] = Case({
            id: caseCount,
            chainId: _chainId,
            suspectAddress: _suspectAddress,
            manifestPin: _manifestPin,
            revision: 1,
            timestamp: block.timestamp,
            investigator: msg.sender
        });
        emit CaseFiled(caseCount, _chainId, _suspectAddress, _manifestPin, 1, msg.sender);
        return caseCount;
    }

    function reviseCase(uint256 _id, bytes32 _manifestPin) external onlyAuthorized {
        require(_id > 0 && _id <= caseCount, "case not found");
        require(_manifestPin != bytes32(0), "empty manifest pin");

        Case storage record = cases[_id];
        record.manifestPin = _manifestPin;
        record.revision += 1;
        record.timestamp = block.timestamp;
        record.investigator = msg.sender;
        emit CaseRevised(_id, _manifestPin, record.revision, msg.sender);
    }

    function getCase(uint256 _id) external view returns (Case memory) {
        require(_id > 0 && _id <= caseCount, "case not found");
        return cases[_id];
    }
}
