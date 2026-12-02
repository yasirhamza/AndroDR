package com.androdr.di

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import com.androdr.integrity.DataStoreMismatchTracker
import com.androdr.integrity.DataStoreReleaseFloorStore
import com.androdr.integrity.MismatchTracker
import com.androdr.integrity.ReleaseFloorStore
import com.androdr.integrity.ReleaseGate
import com.androdr.integrity.SignedReleaseVerifier
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
object IntegrityModule {
    @Provides
    @Singleton
    fun provideReleaseFloorStore(dataStore: DataStore<Preferences>): ReleaseFloorStore =
        DataStoreReleaseFloorStore(dataStore)

    @Provides
    @Singleton
    fun provideMismatchTracker(dataStore: DataStore<Preferences>): MismatchTracker =
        DataStoreMismatchTracker(dataStore)

    /** The feeds see the interface; Task 6's refresher injects the same singleton verifier to commit the floor. */
    @Provides
    @Singleton
    fun provideReleaseGate(verifier: SignedReleaseVerifier): ReleaseGate = verifier
}
