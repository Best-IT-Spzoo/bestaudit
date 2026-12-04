@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        'PSAvoidUsingWriteHost'                        # komunikaty dla człowieka w trybie konsolowym
        'PSUseShouldProcessForStateChangingFunctions'
        'PSUseApprovedVerbs'
        'PSUseSingularNouns'
        'PSAvoidUsingPositionalParameters'
        'PSAvoidUsingEmptyCatchBlock'                  # celowe: opcjonalne dane inwentaryzacji
        'PSReviewUnusedParameter'                      # parametry czytane w funkcjach przez zakres skryptu
        'PSUsePSCredentialType'                        # SqlCredential, nie PSCredential
        'PSAvoidUsingPlainTextForPassword'
    )
}
