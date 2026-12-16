//
//  CLIError.swift
//  EncryptConfigKit
//
//  Created by Pedro Alberto Parra on 10/07/26.
//


enum CLIError: Error {
    case missingRequiredArguments
    case invalidArguments(String)
    case missingEnvironmentKey(String)
    case missingKeySource(String)
    case keyFileNotFound(String)
    case keyFileEmpty(String)
    case environmentNotFound(String)
    case invalidConfigurationFile(String)
    case failedToEncodeSwiftSource

    var errorDescription: String? {
        switch self {
        case .missingRequiredArguments:
            return "Missing required CLI arguments."

        case .invalidArguments(let message):
            return message

        case .missingEnvironmentKey(let key):
            return """
            Environment variable '\(key)' is missing or empty.
            """

        case .missingKeySource(let environment):
            return """
            Environment '\(environment)' must define at least one \
            of 'keyEnvironmentVariable' or 'keyFile'.
            """

        case .keyFileNotFound(let path):
            return """
            Key file '\(path)' was not found. \
            Define 'keyEnvironmentVariable' with a non-empty value \
            or provide the key file.
            """

        case .keyFileEmpty(let path):
            return "Key file '\(path)' is empty."

        case .environmentNotFound(let environment):
            return """
            Environment '\(environment)' was not found \
            in encrypt-config.json.
            """

        case .invalidConfigurationFile(let message):
            return "Invalid configuration file: \(message)"
            
        case .failedToEncodeSwiftSource:
            return "The generated Swift source could not be encoded as UTF-8."
        }
    }
}
