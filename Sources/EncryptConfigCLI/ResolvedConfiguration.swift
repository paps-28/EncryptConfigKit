//
//  ResolvedConfiguration.swift
//  EncryptConfigKit
//
//  Created by Pedro Alberto Parra on 10/07/26.
//

import Foundation

struct ResolvedConfiguration {
    let environment: String
    let input: String
    let keyId: String?
    let keyEnvironmentVariable: String?
    let keyFile: String?

    /// Resuelve la llave de cifrado con la siguiente prioridad:
    ///
    /// 1. La variable de entorno señalada por `keyEnvironmentVariable`
    ///    (útil para definir la llave en el xcconfig del ambiente).
    /// 2. El archivo de llave señalado por `keyFile`
    ///    (útil para descargar la llave desde un repositorio de secretos).
    ///
    /// Si ninguna fuente está disponible o ambas están vacías, se lanza error.
    func resolvePassword(
        processEnvironment: [String: String]
    ) throws -> String {
        if let variableName = keyEnvironmentVariable,
           let value = processEnvironment[variableName],
           !value.isEmpty {
            return value
        }

        if let keyFile {
            let keyFileURL = URL(fileURLWithPath: keyFile)

            guard FileManager.default.fileExists(
                atPath: keyFileURL.path
            ) else {
                throw CLIError.keyFileNotFound(keyFile)
            }

            let value = try String(
                contentsOf: keyFileURL,
                encoding: .utf8
            )
            .trimmingCharacters(in: .whitespacesAndNewlines)

            guard !value.isEmpty else {
                throw CLIError.keyFileEmpty(keyFile)
            }

            return value
        }

        throw CLIError.missingKeySource(environment)
    }
}

func resolveConfiguration(
    arguments: Arguments,
    processEnvironment: [String: String]
) throws -> ResolvedConfiguration {

    if let configPath = arguments.config {
        return try resolveFromConfigurationFile(
            configPath: configPath,
            requestedEnvironment: arguments.environment,
            processEnvironment: processEnvironment
        )
    }

    guard
        let input = arguments.input,
        let keyEnvironment = arguments.keyEnvironment
    else {
        throw CLIError.missingRequiredArguments
    }

    return ResolvedConfiguration(
        environment: arguments.environment ?? "legacy",
        input: input,
        keyId: nil,
        keyEnvironmentVariable: keyEnvironment,
        keyFile: nil
    )
}

private func resolveFromConfigurationFile(
    configPath: String,
    requestedEnvironment: String?,
    processEnvironment: [String: String]
) throws -> ResolvedConfiguration {

    let configURL = URL(
        fileURLWithPath: configPath
    )

    let configData = try Data(
        contentsOf: configURL
    )

    let config: EncryptConfigFile

    do {
        config = try JSONDecoder().decode(
            EncryptConfigFile.self,
            from: configData
        )
    } catch {
        throw CLIError.invalidConfigurationFile(
            error.localizedDescription
        )
    }

    let environment =
        requestedEnvironment
        ?? processEnvironment["CONFIG_ENV"]
        ?? config.defaultEnvironment

    guard let environmentConfig =
        config.environments[environment]
    else {
        throw CLIError.environmentNotFound(
            environment
        )
    }

    let configDirectory =
        configURL.deletingLastPathComponent()

    let inputURL = resolveURL(
        path: environmentConfig.input,
        relativeTo: configDirectory
    )

    let keyFileURL = environmentConfig.keyFile.map {
        resolveURL(
            path: $0,
            relativeTo: configDirectory
        )
    }

    guard environmentConfig.keyEnvironmentVariable != nil
        || environmentConfig.keyFile != nil
    else {
        throw CLIError.missingKeySource(environment)
    }

    return ResolvedConfiguration(
        environment: environment,
        input: inputURL.path,
        keyId: environmentConfig.keyId,
        keyEnvironmentVariable:
            environmentConfig.keyEnvironmentVariable,
        keyFile: keyFileURL?.path
    )
}

private func resolveURL(
    path: String,
    relativeTo baseURL: URL
) -> URL {
    if path.hasPrefix("/") {
        return URL(
            fileURLWithPath: path
        )
    }

    return baseURL
        .appendingPathComponent(path)
        .standardizedFileURL
}
