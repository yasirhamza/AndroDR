package com.androdr.di

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import com.androdr.integrity.DataStoreReleaseFloorStore
import com.androdr.integrity.ReleaseFloorStore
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
}
